import fs from "node:fs";
import {
    FRAME_CONTROL,
    SessionChannel,
    computeHandshakeProof,
    computeSas,
    computeTranscriptHash,
    createSha256Hasher,
    deriveSessionKeys,
    verifyHandshakeProof,
    x25519PublicFromPrivate,
    x25519SharedSecret,
} from "../nearwire/client_web/js/crypto.js";

function hexToBytes(hex) {
    if (hex.length === 0) return new Uint8Array(0);
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
        out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
}

function bytesToHex(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
        out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
}

function throws(fn) {
    try {
        fn();
        return false;
    } catch {
        return true;
    }
}

const input = JSON.parse(fs.readFileSync(0, "utf8"));

const hostPriv = hexToBytes(input.host_priv);
const clientPriv = hexToBytes(input.client_priv);
const pairingSecret = hexToBytes(input.pairing_secret);
const sessionId = input.session_id;

const hostPub = x25519PublicFromPrivate(hostPriv);
const clientPub = x25519PublicFromPrivate(clientPriv);
const sharedSecret = x25519SharedSecret(clientPriv, hostPub);
const proof = computeHandshakeProof(pairingSecret, clientPub);
const proofValid = verifyHandshakeProof(pairingSecret, clientPub, proof);
const transcriptHash = computeTranscriptHash(hostPub, clientPub, sessionId);
const keys = deriveSessionKeys(sharedSecret, pairingSecret, transcriptHash);
const sas = computeSas(keys.sasKey, transcriptHash);

// Streaming single-pass SHA-256 verification across two chunks
const streamHasher = createSha256Hasher();
streamHasher.update(hexToBytes(input.c2h_chunk0));
streamHasher.update(hexToBytes(input.c2h_chunk1));
const streamingSha256 = streamHasher.hex();

// JS encrypts c2h sequence (control + data0 + data1_final)
const clientSendCh = SessionChannel.forClient(sessionId, keys);
const jsC2hFrames = [
    bytesToHex(clientSendCh.encryptControl(input.c2h_control)),
    bytesToHex(clientSendCh.encryptData(input.file_id, 0, hexToBytes(input.c2h_chunk0), false)),
    bytesToHex(clientSendCh.encryptData(input.file_id, 1, hexToBytes(input.c2h_chunk1), true)),
];

// JS encrypts h2c sequence (control + data0_final)
const hostSendCh = SessionChannel.forHost(sessionId, keys);
const jsH2cFrames = [
    bytesToHex(hostSendCh.encryptControl(input.h2c_control)),
    bytesToHex(hostSendCh.encryptData(input.file_id, 0, hexToBytes(input.h2c_chunk0), true)),
];

// JS decrypts Python-encrypted h2c sequence
const clientRecvCh = SessionChannel.forClient(sessionId, keys);
const pyH2cDecrypted = input.py_h2c_frames.map((hexFrame) => {
    const { header, payload } = clientRecvCh.decrypt(hexToBytes(hexFrame));
    if (header.frameType === FRAME_CONTROL) {
        return {
            frameType: header.frameType,
            fileId: header.fileId,
            chunkIndex: header.chunkIndex.toString(),
            isFinal: header.isFinal,
            control: payload,
        };
    }
    return {
        frameType: header.frameType,
        fileId: header.fileId,
        chunkIndex: header.chunkIndex.toString(),
        isFinal: header.isFinal,
        dataHex: bytesToHex(payload),
    };
});

// Fail-closed negative attack checks
const attacks = {
    tampered_ciphertext: throws(() => {
        const ch = SessionChannel.forClient(sessionId, keys);
        ch.decrypt(hexToBytes(input.attacks.tampered_ciphertext));
    }),
    tampered_tag: throws(() => {
        const ch = SessionChannel.forClient(sessionId, keys);
        ch.decrypt(hexToBytes(input.attacks.tampered_tag));
    }),
    tampered_header: throws(() => {
        const ch = SessionChannel.forClient(sessionId, keys);
        ch.decrypt(hexToBytes(input.attacks.tampered_header));
    }),
    replayed_frame: (() => {
        const ch = SessionChannel.forClient(sessionId, keys);
        ch.decrypt(hexToBytes(input.attacks.valid_frame0));
        return throws(() => ch.decrypt(hexToBytes(input.attacks.valid_frame0)));
    })(),
    reordered_frame: throws(() => {
        const ch = SessionChannel.forClient(sessionId, keys);
        ch.decrypt(hexToBytes(input.attacks.valid_frame1));
    }),
    truncated_frame: throws(() => {
        const ch = SessionChannel.forClient(sessionId, keys);
        ch.decrypt(hexToBytes(input.attacks.truncated_frame));
    }),
    zero_pubkey: throws(() => {
        x25519SharedSecret(clientPriv, new Uint8Array(32));
    }),
};

console.log(
    JSON.stringify({
        host_pub: bytesToHex(hostPub),
        client_pub: bytesToHex(clientPub),
        shared_secret: bytesToHex(sharedSecret),
        proof: bytesToHex(proof),
        proof_valid: proofValid,
        transcript_hash: bytesToHex(transcriptHash),
        k_c2h: bytesToHex(keys.kC2H),
        k_h2c: bytesToHex(keys.kH2C),
        sas_key: bytesToHex(keys.sasKey),
        sas,
        streaming_sha256: streamingSha256,
        js_c2h_frames: jsC2hFrames,
        js_h2c_frames: jsH2cFrames,
        py_h2c_decrypted: pyH2cDecrypted,
        attacks,
    })
);
