import {
    FRAME_CONTROL,
    FRAME_DATA,
    SessionChannel,
    b64urlDecode,
    b64urlEncode,
    computeHandshakeProof,
    computeSas,
    computeTranscriptHash,
    constantTimeEqual,
    deriveSessionKeys,
    generateX25519Keypair,
    x25519SharedSecret,
} from "./crypto.js";
import { ReceiveTracker, sendFileEncrypted } from "./transfer.js";

const statusBadge = document.getElementById("statusBadge");
const pairingCard = document.getElementById("pairingCard");
const pairingMessage = document.getElementById("pairingMessage");
const sasBox = document.getElementById("sasBox");
const sasCodeEl = document.getElementById("sasCode");
const transferSection = document.getElementById("transferSection");
const fileInput = document.getElementById("fileInput");
const uploadBtn = document.getElementById("uploadBtn");
const uploadProgress = document.getElementById("uploadProgress");
const uploadProgressBar = document.getElementById("uploadProgressBar");
const uploadStats = document.getElementById("uploadStats");
const fileSelect = document.getElementById("fileSelect");
const refreshBtn = document.getElementById("refreshBtn");
const downloadBtn = document.getElementById("downloadBtn");
const downloadProgress = document.getElementById("downloadProgress");
const downloadProgressBar = document.getElementById("downloadProgressBar");
const downloadStats = document.getElementById("downloadStats");
const noteInput = document.getElementById("noteInput");
const sendNoteBtn = document.getElementById("sendNoteBtn");
const notesList = document.getElementById("notesList");
const mobileWarnBanner = document.getElementById("mobileWarnBanner");
const logEl = document.getElementById("log");

let ws = null;
let channel = null;
let nextFileId = 1;
let mobileReceiveWarnBytes = 500 * 1024 * 1024;
const receiveTracker = new ReceiveTracker();
const waiters = [];

function log(message) {
    const ts = new Date().toLocaleTimeString();
    logEl.textContent += (logEl.textContent ? "\n" : "") + `[${ts}] ${message}`;
    logEl.scrollTop = logEl.scrollHeight;
}

function setBadge(text, kind = "") {
    statusBadge.textContent = text;
    statusBadge.className = kind ? `badge ${kind}` : "badge";
}

function failClosed(reason) {
    setBadge("Disconnected", "err");
    pairingCard.classList.remove("hidden");
    transferSection.classList.add("hidden");
    sasBox.classList.add("hidden");
    pairingMessage.textContent = reason;
    log(`ERROR: ${reason}`);
    receiveTracker.clear();
    while (waiters.length) {
        waiters.shift().reject(new Error(reason));
    }
    if (ws && ws.readyState === WebSocket.OPEN) {
        ws.close(1008);
    }
}

function waitForEvent(expectedType, fileId = null) {
    return new Promise((resolve, reject) => {
        waiters.push({ expectedType, fileId, resolve, reject });
    });
}

function resolveWaiters(msg) {
    for (let i = waiters.length - 1; i >= 0; i--) {
        const w = waiters[i];
        if (msg.type === "ERROR") {
            waiters.splice(i, 1);
            w.resolve(msg);
        } else if (msg.type === w.expectedType && (w.fileId === null || msg.file_id === w.fileId)) {
            waiters.splice(i, 1);
            w.resolve(msg);
        }
    }
}

function parsePairingFragment() {
    const rawHash = window.location.hash.startsWith("#")
        ? window.location.hash.slice(1)
        : window.location.hash;
    if (!rawHash) {
        return null;
    }
    const params = new URLSearchParams(rawHash);
    const sid = params.get("sid");
    const sB64 = params.get("s");
    const kB64 = params.get("k");
    if (!sid || !sB64 || !kB64) {
        return null;
    }
    // Scrub fragment immediately so secrets do not linger in the address bar/history
    history.replaceState(null, "", window.location.pathname);
    return {
        sid,
        pairingSecret: b64urlDecode(sB64),
        hostPubFromQr: b64urlDecode(kB64),
    };
}

function detectDeviceName() {
    const ua = navigator.userAgent || "";
    if (/iPhone/i.test(ua)) return "iPhone";
    if (/iPad/i.test(ua)) return "iPad";
    if (/Android/i.test(ua)) return "Android Browser";
    return "Web Browser";
}

function triggerBlobDownload(name, blob) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
}

function formatProgressStats(doneBytes, totalBytes, mbps, etaSec) {
    const doneMb = (doneBytes / (1024 * 1024)).toFixed(1);
    const totalMb = (totalBytes / (1024 * 1024)).toFixed(1);
    const eta = etaSec >= 0.05 ? `${etaSec.toFixed(1)}s` : "done";
    return `${doneMb} / ${totalMb} MB • ${mbps.toFixed(1)} MB/s • ETA ${eta}`;
}

async function copyTextWithFallback(text) {
    if (navigator.clipboard && window.isSecureContext) {
        try {
            await navigator.clipboard.writeText(text);
            return true;
        } catch {
            // Fall through to legacy textarea fallback
        }
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
        ok = document.execCommand("copy");
    } catch {
        ok = false;
    }
    ta.remove();
    return ok;
}

function appendNote(text, label = "From desktop") {
    const item = document.createElement("div");
    item.className = "note-item";

    const textEl = document.createElement("div");
    textEl.className = "note-text";
    textEl.textContent = text;

    const copyBtn = document.createElement("button");
    copyBtn.className = "secondary";
    copyBtn.textContent = "Copy";
    copyBtn.onclick = async () => {
        const ok = await copyTextWithFallback(text);
        copyBtn.textContent = ok ? "Copied" : "Failed";
        setTimeout(() => {
            copyBtn.textContent = "Copy";
        }, 1200);
    };

    item.appendChild(textEl);
    item.appendChild(copyBtn);
    notesList.prepend(item);
    log(`${label}: encrypted note (${text.length} chars).`);
}

function requestFileList() {
    if (!ws || !channel) return;
    ws.send(channel.encryptControl({ type: "LIST_FILES" }));
}

function handleEncryptedControl(msg) {
    resolveWaiters(msg);
    if (msg.type === "FILE_LIST") {
        const files = Array.isArray(msg.files) ? msg.files : [];
        fileSelect.innerHTML = "";
        if (files.length === 0) {
            const opt = document.createElement("option");
            opt.value = "";
            opt.textContent = "No files on host yet";
            fileSelect.appendChild(opt);
            downloadBtn.disabled = true;
        } else {
            for (const name of files) {
                const opt = document.createElement("option");
                opt.value = name;
                opt.textContent = name;
                fileSelect.appendChild(opt);
            }
            downloadBtn.disabled = false;
        }
    } else if (msg.type === "FILE_MANIFEST") {
        receiveTracker.startManifest(msg);
        const oversized = msg.files.find((f) => (f.size_bytes || 0) > mobileReceiveWarnBytes);
        if (oversized) {
            const sizeMb = ((oversized.size_bytes || 0) / (1024 * 1024)).toFixed(0);
            const warnText = `Large download (${sizeMb} MB): mobile browsers buffer received files in memory; mobile Safari may fail on multi-GB downloads.`;
            mobileWarnBanner.textContent = warnText;
            mobileWarnBanner.classList.remove("hidden");
            log(`WARNING: ${warnText}`);
        } else {
            mobileWarnBanner.classList.add("hidden");
        }
        downloadProgress.classList.remove("hidden");
        downloadProgressBar.style.width = "0%";
        downloadStats.classList.remove("hidden");
        downloadStats.textContent = "Starting download...";
        log(`Receiving ${msg.files.map((f) => `${f.name} (${f.size_bytes} B)`).join(", ")}...`);
    } else if (msg.type === "TRANSFER_DONE") {
        let result;
        try {
            result = receiveTracker.complete(msg.file_id, msg.sha256 || "");
        } catch (err) {
            failClosed(err.message);
            return;
        }
        if (result) {
            downloadProgressBar.style.width = "100%";
            downloadStats.textContent = formatProgressStats(result.bytes, result.bytes, result.mbps, 0);
            triggerBlobDownload(result.name, result.blob);
            log(`Downloaded ${result.name} (${result.bytes} B in ${result.elapsedSec.toFixed(2)}s, ${result.mbps.toFixed(2)} MB/s, sha256: ${result.sha256.slice(0, 12)}...)`);
        }
    } else if (msg.type === "TEXT_MESSAGE") {
        if (typeof msg.text === "string") {
            appendNote(msg.text, "Received note");
        }
    } else if (msg.type === "TEXT_ACK") {
        log(`Note delivered encrypted (${msg.length} chars).`);
    } else if (msg.type === "ERROR") {
        log(`Server error (${msg.code}): ${msg.message}`);
    }
}

async function startPairing() {
    let pairing;
    try {
        pairing = parsePairingFragment();
    } catch (err) {
        failClosed(`Invalid pairing link: ${err.message}`);
        return;
    }
    if (!pairing) {
        setBadge("Scan QR", "err");
        pairingMessage.textContent = "Missing pairing credentials. Scan the QR code shown in your desktop terminal to connect.";
        log("No pairing fragment found in URL.");
        return;
    }

    const { sid, pairingSecret, hostPubFromQr } = pairing;
    const { privateKey: clientPriv, publicKey: clientPub } = generateX25519Keypair();
    const proof = computeHandshakeProof(pairingSecret, clientPub);
    const scheme = location.protocol === "https:" ? "wss" : "ws";
    const wsUrl = `${scheme}://${location.host}/ws/${encodeURIComponent(sid)}`;

    let phase = "HANDSHAKE";
    setBadge("Pairing...");
    pairingMessage.textContent = "Connecting to desktop daemon...";
    ws = new WebSocket(wsUrl);
    ws.binaryType = "arraybuffer";

    ws.onopen = () => {
        ws.send(
            JSON.stringify({
                type: "CLIENT_HELLO",
                session_id: sid,
                device_name: detectDeviceName(),
                client_public_key: b64urlEncode(clientPub),
                proof: b64urlEncode(proof),
            })
        );
        log("Sent CLIENT_HELLO with HMAC proof.");
    };

    ws.onmessage = (event) => {
        if (phase === "AUTHENTICATED") {
            if (typeof event.data === "string") {
                failClosed("Rejected unexpected plaintext frame after authentication.");
                return;
            }
            try {
                const { header, payload } = channel.decrypt(new Uint8Array(event.data));
                if (header.frameType === FRAME_CONTROL) {
                    handleEncryptedControl(payload);
                } else if (header.frameType === FRAME_DATA) {
                    const p = receiveTracker.handleChunk(header, payload);
                    const pct = p.sizeBytes > 0 ? Math.min(100, (p.receivedBytes / p.sizeBytes) * 100) : 100;
                    downloadProgressBar.style.width = `${pct.toFixed(1)}%`;
                    downloadStats.textContent = formatProgressStats(p.receivedBytes, p.sizeBytes, p.mbps, p.etaSec);
                }
            } catch (err) {
                failClosed(`Encrypted frame rejected: ${err.message}`);
            }
            return;
        }

        if (typeof event.data !== "string") {
            failClosed("Unexpected binary frame during handshake.");
            return;
        }

        let msg;
        try {
            msg = JSON.parse(event.data);
        } catch {
            failClosed("Malformed handshake message.");
            return;
        }

        if (msg.type === "ERROR") {
            failClosed(`${msg.code}: ${msg.message}`);
            return;
        }

        if (phase === "HANDSHAKE" && msg.type === "SERVER_HELLO") {
            let serverHostPub;
            try {
                serverHostPub = b64urlDecode(msg.host_public_key);
            } catch (err) {
                failClosed(`Invalid host public key: ${err.message}`);
                return;
            }
            if (!constantTimeEqual(serverHostPub, hostPubFromQr)) {
                failClosed("Host public key mismatch with QR code (possible MitM attack).");
                return;
            }
            if (typeof msg.mobile_receive_warn_bytes === "number" && msg.mobile_receive_warn_bytes > 0) {
                mobileReceiveWarnBytes = msg.mobile_receive_warn_bytes;
            }
            try {
                const shared = x25519SharedSecret(clientPriv, serverHostPub);
                const th = computeTranscriptHash(serverHostPub, clientPub, sid);
                const keys = deriveSessionKeys(shared, pairingSecret, th);
                const sas = computeSas(keys.sasKey, th);
                channel = SessionChannel.forClient(sid, keys);
                phase = "AWAITING_SAS";
                setBadge("Verify SAS");
                pairingMessage.textContent = "Confirm this 6-digit code matches the desktop terminal, then approve on the desktop.";
                sasCodeEl.textContent = `${sas.slice(0, 3)} ${sas.slice(3)}`;
                sasBox.classList.remove("hidden");
                log("Derived session keys locally; awaiting host SAS approval.");
            } catch (err) {
                failClosed(`Key derivation failed: ${err.message}`);
            }
            return;
        }

        if (phase === "AWAITING_SAS" && msg.type === "SAS_CONFIRMED") {
            phase = "AUTHENTICATED";
            setBadge("Encrypted", "ok");
            pairingCard.classList.add("hidden");
            transferSection.classList.remove("hidden");
            log("SAS approved by host. End-to-end AES-GCM-256 channel active.");
            requestFileList();
            return;
        }

        failClosed(`Unexpected handshake message: ${msg.type}`);
    };

    ws.onclose = () => {
        if (phase !== "AUTHENTICATED") {
            setBadge("Disconnected", "err");
        }
        log("WebSocket closed.");
    };
}

uploadBtn.onclick = async () => {
    const file = fileInput.files && fileInput.files[0];
    if (!file || !ws || !channel) return;
    uploadBtn.disabled = true;
    uploadProgress.classList.remove("hidden");
    uploadProgressBar.style.width = "0%";
    uploadStats.classList.remove("hidden");
    uploadStats.textContent = "Starting upload...";
    const fileId = nextFileId++;
    try {
        log(`Uploading ${file.name} (${file.size} B) encrypted...`);
        const stats = await sendFileEncrypted(ws, channel, file, fileId, {
            waitForEvent,
            onProgress: ({ sent, total, mbps, etaSec }) => {
                const pct = total > 0 ? Math.min(100, (sent / total) * 100) : 100;
                uploadProgressBar.style.width = `${pct.toFixed(1)}%`;
                uploadStats.textContent = formatProgressStats(sent, total, mbps, etaSec);
            },
        });
        uploadStats.textContent = formatProgressStats(stats.bytes, stats.bytes, stats.mbps, 0);
        log(`Uploaded ${file.name} -> ${stats.savedName} (${stats.bytes} B in ${stats.elapsedSec.toFixed(2)}s, ${stats.mbps.toFixed(2)} MB/s, sha256: ${stats.sha256.slice(0, 12)}...)`);
        requestFileList();
    } catch (err) {
        log(`Upload error: ${err.message}`);
    } finally {
        uploadBtn.disabled = false;
    }
};

refreshBtn.onclick = () => requestFileList();

downloadBtn.onclick = () => {
    const name = fileSelect.value;
    if (!name || !ws || !channel) return;
    const fileId = nextFileId++;
    ws.send(channel.encryptControl({ type: "DOWNLOAD_REQUEST", filename: name, file_id: fileId }));
    log(`Requested encrypted download: ${name}`);
};

sendNoteBtn.onclick = () => {
    const text = noteInput.value;
    if (!text || !ws || !channel) return;
    ws.send(channel.encryptControl({ type: "TEXT_MESSAGE", text }));
    noteInput.value = "";
};

startPairing();
