// NearWire browser crypto & binary framing mirror of nearwire/core/framing.py + crypto.py.
// Pure ESM with zero external network calls (uses locally vendored @noble/* bundle).

import { x25519, sha256, hkdf, hmac, gcm } from "./vendor/noble.js";

export const FRAME_DATA = 0x01;
export const FRAME_CONTROL = 0x02;
const VALID_FRAME_TYPES = new Set([FRAME_DATA, FRAME_CONTROL]);

export const FLAG_NONE = 0x00;
export const FLAG_FINAL = 0x01;
const ALLOWED_FLAGS_MASK = FLAG_FINAL;

export const HEADER_SIZE = 14;
export const GCM_TAG_SIZE = 16;

export const PREFIX_C2H = new Uint8Array([0x43, 0x32, 0x48, 0x00]); // "C2H\0"
export const PREFIX_H2C = new Uint8Array([0x48, 0x32, 0x43, 0x00]); // "H2C\0"

const KEY_LEN = 32;
const PREFIX_LEN = 4;
const MAX_UINT32 = 0xffffffffn;
const MAX_UINT64 = 0xffffffffffffffffn;
const ZERO_32 = new Uint8Array(32);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export class CryptoError extends Error {
    constructor(message) {
        super(message);
        this.name = "CryptoError";
    }
}

function concatBytes(...arrays) {
    let total = 0;
    for (const a of arrays) total += a.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
        out.set(a, offset);
        offset += a.length;
    }
    return out;
}

export function constantTimeEqual(a, b) {
    if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
        return false;
    }
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff === 0;
}

export function b64urlEncode(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) {
        bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(str) {
    if (typeof str !== "string") {
        throw new CryptoError("Expected base64url string");
    }
    const normalized = str.replace(/-/g, "+").replace(/_/g, "/");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) {
        throw new CryptoError("Invalid base64url input");
    }
    const padLen = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + "=".repeat(padLen);
    let bin;
    try {
        bin = atob(padded);
    } catch (err) {
        throw new CryptoError(`Invalid base64url input: ${err.message}`);
    }
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i);
    }
    return out;
}

export function generateX25519Keypair() {
    const privateKey = globalThis.crypto.getRandomValues(new Uint8Array(KEY_LEN));
    const publicKey = x25519.getPublicKey(privateKey);
    return { privateKey, publicKey };
}

export function x25519PublicFromPrivate(privBytes) {
    if (!(privBytes instanceof Uint8Array) || privBytes.length !== KEY_LEN) {
        throw new CryptoError(`X25519 private key must be ${KEY_LEN} bytes`);
    }
    return x25519.getPublicKey(privBytes);
}

export function x25519SharedSecret(privBytes, peerPubBytes) {
    if (!(privBytes instanceof Uint8Array) || privBytes.length !== KEY_LEN) {
        throw new CryptoError(`X25519 private key must be ${KEY_LEN} bytes`);
    }
    if (!(peerPubBytes instanceof Uint8Array) || peerPubBytes.length !== KEY_LEN) {
        throw new CryptoError(`X25519 peer public key must be ${KEY_LEN} bytes`);
    }
    let shared;
    try {
        shared = x25519.getSharedSecret(privBytes, peerPubBytes);
    } catch (err) {
        throw new CryptoError(`X25519 exchange failed: ${err.message}`);
    }
    if (constantTimeEqual(shared, ZERO_32)) {
        throw new CryptoError("Rejected low-order X25519 public key (all-zero shared secret)");
    }
    return shared;
}

export function computeHandshakeProof(pairingSecret, clientPub) {
    return hmac(sha256, pairingSecret, clientPub);
}

export function verifyHandshakeProof(pairingSecret, clientPub, proof) {
    const expected = computeHandshakeProof(pairingSecret, clientPub);
    return constantTimeEqual(expected, proof);
}

export function computeTranscriptHash(hostPub, clientPub, sessionId) {
    return sha256(concatBytes(hostPub, clientPub, textEncoder.encode(sessionId)));
}

export function createSha256Hasher() {
    const h = sha256.create();
    return {
        update(bytes) {
            h.update(bytes);
        },
        hex() {
            const digest = h.digest();
            let out = "";
            for (let i = 0; i < digest.length; i++) {
                out += digest[i].toString(16).padStart(2, "0");
            }
            return out;
        },
    };
}

export function deriveSessionKeys(sharedSecret, pairingSecret, transcriptHash) {
    const okm = hkdf(sha256, sharedSecret, pairingSecret, transcriptHash, 96);
    return {
        kC2H: okm.slice(0, 32),
        kH2C: okm.slice(32, 64),
        sasKey: okm.slice(64, 96),
    };
}

export function computeSas(sasKey, transcriptHash) {
    const mac = hmac(sha256, sasKey, transcriptHash);
    const view = new DataView(mac.buffer, mac.byteOffset, 4);
    const code = view.getUint32(0, false) % 1_000_000;
    return code.toString().padStart(6, "0");
}

export function packHeader(frameType, fileId, chunkIndex, flags = FLAG_NONE) {
    if (!Number.isInteger(frameType) || !VALID_FRAME_TYPES.has(frameType)) {
        throw new CryptoError(`Invalid frame_type: ${frameType}`);
    }
    const fid = BigInt(fileId);
    if (fid < 0n || fid > MAX_UINT32) {
        throw new CryptoError(`file_id out of uint32 range: ${fileId}`);
    }
    const cidx = BigInt(chunkIndex);
    if (cidx < 0n || cidx > MAX_UINT64) {
        throw new CryptoError(`chunk_index out of uint64 range: ${chunkIndex}`);
    }
    if (!Number.isInteger(flags) || flags < 0 || flags > 0xff) {
        throw new CryptoError(`flags out of uint8 range: ${flags}`);
    }
    if ((flags & ~ALLOWED_FLAGS_MASK) !== 0) {
        throw new CryptoError(`Unknown flag bits set: 0x${flags.toString(16)}`);
    }
    const out = new Uint8Array(HEADER_SIZE);
    const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
    view.setUint8(0, frameType);
    view.setUint32(1, Number(fid), false);
    view.setBigUint64(5, cidx, false);
    view.setUint8(13, flags);
    return out;
}

export function unpackHeader(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length < HEADER_SIZE) {
        throw new CryptoError(`Truncated header: expected at least ${HEADER_SIZE} bytes`);
    }
    const view = new DataView(bytes.buffer, bytes.byteOffset, HEADER_SIZE);
    const frameType = view.getUint8(0);
    if (!VALID_FRAME_TYPES.has(frameType)) {
        throw new CryptoError(`Invalid frame_type: 0x${frameType.toString(16)}`);
    }
    const fileId = view.getUint32(1, false);
    const chunkIndex = view.getBigUint64(5, false);
    const flags = view.getUint8(13);
    if ((flags & ~ALLOWED_FLAGS_MASK) !== 0) {
        throw new CryptoError(`Unknown flag bits set: 0x${flags.toString(16)}`);
    }
    return {
        frameType,
        fileId,
        chunkIndex,
        flags,
        isFinal: (flags & FLAG_FINAL) !== 0,
    };
}

export function buildNonce(prefix, counter) {
    if (!(prefix instanceof Uint8Array) || prefix.length !== PREFIX_LEN) {
        throw new CryptoError(`Nonce prefix must be ${PREFIX_LEN} bytes`);
    }
    const cnt = BigInt(counter);
    if (cnt < 0n || cnt > MAX_UINT64) {
        throw new CryptoError(`Nonce counter out of uint64 range: ${counter}`);
    }
    const out = new Uint8Array(12);
    out.set(prefix, 0);
    const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
    view.setBigUint64(4, cnt, false);
    return out;
}

export function buildAad(sessionId, headerBytes) {
    return concatBytes(textEncoder.encode(sessionId), headerBytes);
}

export class DirectionalCipher {
    constructor(key, prefix, sessionId) {
        if (!(key instanceof Uint8Array) || key.length !== KEY_LEN) {
            throw new CryptoError(`AES-GCM key must be ${KEY_LEN} bytes`);
        }
        if (!(prefix instanceof Uint8Array) || prefix.length !== PREFIX_LEN) {
            throw new CryptoError(`Nonce prefix must be ${PREFIX_LEN} bytes`);
        }
        this._key = key;
        this._prefix = prefix;
        this._sessionId = sessionId;
        this._counter = 0n;
    }

    get counter() {
        return this._counter;
    }

    encryptFrame(frameType, fileId, chunkIndex, flags, plaintext) {
        const headerBytes = packHeader(frameType, fileId, chunkIndex, flags);
        const nonce = buildNonce(this._prefix, this._counter);
        const aad = buildAad(this._sessionId, headerBytes);
        const cipher = gcm(this._key, nonce, aad);
        const ctAndTag = cipher.encrypt(plaintext);
        this._counter += 1n;
        return concatBytes(headerBytes, ctAndTag);
    }

    decryptFrame(rawFrame) {
        const minSize = HEADER_SIZE + GCM_TAG_SIZE;
        if (!(rawFrame instanceof Uint8Array) || rawFrame.length < minSize) {
            throw new CryptoError(`Truncated frame: expected at least ${minSize} bytes`);
        }
        const headerBytes = rawFrame.subarray(0, HEADER_SIZE);
        const header = unpackHeader(headerBytes);
        const ctAndTag = rawFrame.subarray(HEADER_SIZE);
        const nonce = buildNonce(this._prefix, this._counter);
        const aad = buildAad(this._sessionId, headerBytes);
        let plaintext;
        try {
            const cipher = gcm(this._key, nonce, aad);
            plaintext = cipher.decrypt(ctAndTag);
        } catch (err) {
            throw new CryptoError(`AES-GCM authentication failed: ${err.message}`);
        }
        this._counter += 1n;
        return { header, plaintext };
    }
}

export class SessionChannel {
    constructor(sendCipher, recvCipher) {
        this._send = sendCipher;
        this._recv = recvCipher;
        this._sendControlSeq = 0n;
        this._recvControlSeq = 0n;
    }

    static forHost(sessionId, keys) {
        return new SessionChannel(
            new DirectionalCipher(keys.kH2C, PREFIX_H2C, sessionId),
            new DirectionalCipher(keys.kC2H, PREFIX_C2H, sessionId),
        );
    }

    static forClient(sessionId, keys) {
        return new SessionChannel(
            new DirectionalCipher(keys.kC2H, PREFIX_C2H, sessionId),
            new DirectionalCipher(keys.kH2C, PREFIX_H2C, sessionId),
        );
    }

    encryptData(fileId, chunkIndex, plaintext, isFinal = false) {
        const flags = isFinal ? FLAG_FINAL : FLAG_NONE;
        return this._send.encryptFrame(FRAME_DATA, fileId, chunkIndex, flags, plaintext);
    }

    encryptControl(message) {
        const encoded = textEncoder.encode(JSON.stringify(message));
        const frame = this._send.encryptFrame(
            FRAME_CONTROL,
            0,
            this._sendControlSeq,
            FLAG_NONE,
            encoded,
        );
        this._sendControlSeq += 1n;
        return frame;
    }

    decrypt(rawFrame) {
        const { header, plaintext } = this._recv.decryptFrame(rawFrame);
        if (header.frameType === FRAME_CONTROL) {
            if (header.chunkIndex !== this._recvControlSeq) {
                throw new CryptoError(
                    `Control frame sequence mismatch: expected ${this._recvControlSeq}, got ${header.chunkIndex}`
                );
            }
            let payload;
            try {
                payload = JSON.parse(textDecoder.decode(plaintext));
            } catch (err) {
                throw new CryptoError(`Invalid encrypted control payload: ${err.message}`);
            }
            if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
                throw new CryptoError("Encrypted control payload must be a JSON object");
            }
            this._recvControlSeq += 1n;
            return { header, payload };
        }
        return { header, payload: plaintext };
    }
}
