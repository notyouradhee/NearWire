// Encrypted chunked file upload & download helpers with backpressure and single-pass SHA-256.

import { createSha256Hasher } from "./crypto.js";

export const DEFAULT_CHUNK_SIZE = 65536;
export const HIGH_WATER_BYTES = 8 * 1024 * 1024;

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Send a File in encrypted 64 KiB binary frames with bufferedAmount backpressure
 * and single-pass streaming SHA-256 verification on TRANSFER_DONE.
 */
export async function sendFileEncrypted(ws, channel, file, fileId, { onProgress, waitForEvent } = {}) {
    const chunkSize = DEFAULT_CHUNK_SIZE;
    const totalChunks = Math.max(1, Math.ceil(file.size / chunkSize));
    const startTime = performance.now();
    const hasher = createSha256Hasher();

    const manifestFrame = channel.encryptControl({
        type: "FILE_MANIFEST",
        files: [
            {
                file_id: fileId,
                name: file.name,
                size_bytes: file.size,
                mime_type: file.type || "application/octet-stream",
                chunk_size: chunkSize,
                total_chunks: totalChunks,
            },
        ],
    });
    ws.send(manifestFrame);

    if (waitForEvent) {
        const resp = await waitForEvent("FILE_ACCEPT", fileId);
        if (resp.type === "ERROR") {
            throw new Error(resp.message || resp.code || "Upload rejected");
        }
    }

    if (file.size === 0) {
        ws.send(channel.encryptData(fileId, 0, new Uint8Array(0), true));
        if (onProgress) onProgress({ sent: 0, total: 0, mbps: 0, etaSec: 0 });
    } else {
        let offset = 0;
        for (let idx = 0; idx < totalChunks; idx++) {
            while (ws.bufferedAmount > HIGH_WATER_BYTES) {
                await sleep(10);
            }
            const end = Math.min(offset + chunkSize, file.size);
            const buf = new Uint8Array(await file.slice(offset, end).arrayBuffer());
            hasher.update(buf);
            const isFinal = idx === totalChunks - 1;
            ws.send(channel.encryptData(fileId, idx, buf, isFinal));
            offset = end;
            if (onProgress) {
                const elapsedSec = Math.max((performance.now() - startTime) / 1000, 0.001);
                const mbps = (offset / (1024 * 1024)) / elapsedSec;
                const remainingBytes = Math.max(file.size - offset, 0);
                const etaSec = mbps > 0 ? (remainingBytes / (1024 * 1024)) / mbps : 0;
                onProgress({ sent: offset, total: file.size, mbps, etaSec });
            }
        }
    }

    const sha256Hex = hasher.hex();
    ws.send(channel.encryptControl({ type: "TRANSFER_DONE", file_id: fileId, sha256: sha256Hex }));

    let done = null;
    if (waitForEvent) {
        done = await waitForEvent("TRANSFER_DONE", fileId);
        if (done.type === "ERROR") {
            throw new Error(done.message || done.code || "Upload failed");
        }
    }

    const elapsedSec = Math.max((performance.now() - startTime) / 1000, 0.001);
    const mbps = (file.size / (1024 * 1024)) / elapsedSec;
    return {
        bytes: file.size,
        elapsedSec,
        mbps,
        savedName: (done && done.saved_name) || file.name,
        sha256: sha256Hex,
    };
}

/**
 * Tracks incoming encrypted FILE_MANIFEST + FRAME_DATA chunks, computes single-pass
 * SHA-256, and fails closed on missing chunks, wrong order, missing FLAG_FINAL, or checksum mismatch.
 */
export class ReceiveTracker {
    constructor() {
        this._active = new Map();
    }

    startManifest(manifest) {
        if (!manifest || !Array.isArray(manifest.files)) {
            throw new Error("Invalid FILE_MANIFEST");
        }
        for (const item of manifest.files) {
            const totalChunks = item.size_bytes === 0 ? 1 : item.total_chunks;
            if (!Number.isInteger(item.file_id) || !Number.isInteger(totalChunks) || totalChunks < 1) {
                throw new Error("Invalid manifest file entry");
            }
            this._active.set(item.file_id, {
                fileId: item.file_id,
                name: item.name || "download.bin",
                mimeType: item.mime_type || "application/octet-stream",
                sizeBytes: item.size_bytes || 0,
                totalChunks,
                expectedChunk: 0n,
                receivedBytes: 0,
                chunks: [],
                hasher: createSha256Hasher(),
                finalReceived: false,
                startTime: performance.now(),
            });
        }
    }

    handleChunk(header, payload) {
        const entry = this._active.get(header.fileId);
        if (!entry) {
            throw new Error(`Unexpected data chunk for unknown file_id=${header.fileId}`);
        }
        if (header.chunkIndex !== entry.expectedChunk) {
            this._active.delete(header.fileId);
            throw new Error(`Chunk order mismatch: expected ${entry.expectedChunk}, got ${header.chunkIndex}`);
        }
        entry.chunks.push(payload);
        entry.hasher.update(payload);
        entry.receivedBytes += payload.byteLength;
        entry.expectedChunk += 1n;

        if (header.isFinal) {
            if (Number(entry.expectedChunk) !== entry.totalChunks) {
                this._active.delete(header.fileId);
                throw new Error("Truncated file: final flag arrived early");
            }
            entry.finalReceived = true;
        } else if (Number(entry.expectedChunk) >= entry.totalChunks) {
            this._active.delete(header.fileId);
            throw new Error("Truncated file: missing final flag");
        }
        const elapsedSec = Math.max((performance.now() - entry.startTime) / 1000, 0.001);
        const mbps = (entry.receivedBytes / (1024 * 1024)) / elapsedSec;
        const remainingBytes = Math.max(entry.sizeBytes - entry.receivedBytes, 0);
        const etaSec = mbps > 0 ? (remainingBytes / (1024 * 1024)) / mbps : 0;
        return {
            receivedBytes: entry.receivedBytes,
            sizeBytes: entry.sizeBytes,
            mbps,
            etaSec,
        };
    }

    complete(fileId, reportedSha256 = "") {
        const entry = this._active.get(fileId);
        if (!entry) {
            return null;
        }
        this._active.delete(fileId);
        if (!entry.finalReceived || Number(entry.expectedChunk) !== entry.totalChunks) {
            throw new Error("Truncated transfer: incomplete chunks on TRANSFER_DONE");
        }
        const actualSha256 = entry.hasher.hex();
        if (!reportedSha256 || reportedSha256.toLowerCase() !== actualSha256) {
            throw new Error("HASH_MISMATCH: downloaded file checksum mismatch");
        }
        const elapsedSec = Math.max((performance.now() - entry.startTime) / 1000, 0.001);
        const mbps = (entry.receivedBytes / (1024 * 1024)) / elapsedSec;
        const blob = new Blob(entry.chunks, { type: entry.mimeType });
        return {
            name: entry.name,
            blob,
            bytes: entry.receivedBytes,
            elapsedSec,
            mbps,
            sha256: actualSha256,
        };
    }

    clear() {
        this._active.clear();
    }
}
