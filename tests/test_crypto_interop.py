import hashlib
import json
from pathlib import Path
import subprocess

from nearwire.core.crypto import (
    SessionChannel,
    compute_handshake_proof,
    compute_sas,
    compute_transcript_hash,
    derive_session_keys,
    x25519_public_from_private,
    x25519_shared_secret,
)
from nearwire.core.framing import FLAG_FINAL, FRAME_CONTROL, FRAME_DATA

RUNNER = Path(__file__).resolve().parent / "js_vector_runner.mjs"


def test_python_js_crypto_interop_and_attacks():
    # Deterministic vectors for reproducible cross-language verification
    host_priv = bytes(range(1, 33))
    client_priv = bytes(range(33, 65))
    pairing_secret = bytes(range(100, 116))
    session_id = "interop-session-001"
    file_id = 7

    host_pub = x25519_public_from_private(host_priv)
    client_pub = x25519_public_from_private(client_priv)
    shared = x25519_shared_secret(host_priv, client_pub)
    proof = compute_handshake_proof(pairing_secret, client_pub)
    transcript_hash = compute_transcript_hash(host_pub, client_pub, session_id)
    keys = derive_session_keys(shared, pairing_secret, transcript_hash)
    sas = compute_sas(keys.sas_key, transcript_hash)

    c2h_control = {"type": "FILE_MANIFEST", "files": [{"file_id": file_id, "name": "notes.pdf"}]}
    c2h_chunk0 = b"NearWire client chunk zero - " * 5
    c2h_chunk1 = b"NearWire final client chunk!"

    h2c_control = {"type": "FILE_ACCEPT", "file_id": file_id}
    h2c_chunk0 = b"NearWire host payload bytes!!" * 4

    # Python expected c2h frames
    py_client_send = SessionChannel.for_client(session_id, keys)
    py_c2h_frames = [
        py_client_send.encrypt_control(c2h_control).hex(),
        py_client_send.encrypt_data(file_id, 0, c2h_chunk0, is_final=False).hex(),
        py_client_send.encrypt_data(file_id, 1, c2h_chunk1, is_final=True).hex(),
    ]

    # Python expected h2c frames
    py_host_send = SessionChannel.for_host(session_id, keys)
    h2c_frame0 = py_host_send.encrypt_control(h2c_control)
    h2c_frame1 = py_host_send.encrypt_data(file_id, 0, h2c_chunk0, is_final=True)
    py_h2c_frames = [h2c_frame0.hex(), h2c_frame1.hex()]

    # Build negative attack vectors from valid h2c_frame0
    tampered_ct = bytearray(h2c_frame0)
    tampered_ct[15] ^= 0x01

    tampered_tag = bytearray(h2c_frame0)
    tampered_tag[-1] ^= 0x80

    tampered_hdr = bytearray(h2c_frame0)
    tampered_hdr[13] = FLAG_FINAL

    vector_input = {
        "host_priv": host_priv.hex(),
        "client_priv": client_priv.hex(),
        "pairing_secret": pairing_secret.hex(),
        "session_id": session_id,
        "file_id": file_id,
        "c2h_control": c2h_control,
        "c2h_chunk0": c2h_chunk0.hex(),
        "c2h_chunk1": c2h_chunk1.hex(),
        "h2c_control": h2c_control,
        "h2c_chunk0": h2c_chunk0.hex(),
        "py_h2c_frames": py_h2c_frames,
        "attacks": {
            "valid_frame0": h2c_frame0.hex(),
            "valid_frame1": h2c_frame1.hex(),
            "tampered_ciphertext": bytes(tampered_ct).hex(),
            "tampered_tag": bytes(tampered_tag).hex(),
            "tampered_header": bytes(tampered_hdr).hex(),
            "truncated_frame": h2c_frame0[:-2].hex(),
        },
    }

    proc = subprocess.run(
        ["node", str(RUNNER)],
        input=json.dumps(vector_input),
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node runner failed: {proc.stderr}"
    result = json.loads(proc.stdout)

    # Byte-identical key schedule and SAS
    assert result["host_pub"] == host_pub.hex()
    assert result["client_pub"] == client_pub.hex()
    assert result["shared_secret"] == shared.hex()
    assert result["proof"] == proof.hex()
    assert result["proof_valid"] is True
    assert result["transcript_hash"] == transcript_hash.hex()
    assert result["k_c2h"] == keys.k_c2h.hex()
    assert result["k_h2c"] == keys.k_h2c.hex()
    assert result["sas_key"] == keys.sas_key.hex()
    assert result["sas"] == sas
    assert result["streaming_sha256"] == hashlib.sha256(c2h_chunk0 + c2h_chunk1).hexdigest()

    # Byte-identical encrypted frames in both directions
    assert result["js_c2h_frames"] == py_c2h_frames
    assert result["js_h2c_frames"] == py_h2c_frames

    # JS decrypted Python-encrypted frames accurately
    assert result["py_h2c_decrypted"][0] == {
        "frameType": FRAME_CONTROL,
        "fileId": 0,
        "chunkIndex": "0",
        "isFinal": False,
        "control": h2c_control,
    }
    assert result["py_h2c_decrypted"][1] == {
        "frameType": FRAME_DATA,
        "fileId": file_id,
        "chunkIndex": "0",
        "isFinal": True,
        "dataHex": h2c_chunk0.hex(),
    }

    # Python decrypts JS-encrypted frames accurately
    py_host_recv = SessionChannel.for_host(session_id, keys)
    hdr0, d0 = py_host_recv.decrypt(bytes.fromhex(result["js_c2h_frames"][0]))
    hdr1, d1 = py_host_recv.decrypt(bytes.fromhex(result["js_c2h_frames"][1]))
    hdr2, d2 = py_host_recv.decrypt(bytes.fromhex(result["js_c2h_frames"][2]))
    assert hdr0.frame_type == FRAME_CONTROL and d0 == c2h_control
    assert (hdr1.frame_type, hdr1.file_id, hdr1.chunk_index, hdr1.is_final, d1) == (
        FRAME_DATA, file_id, 0, False, c2h_chunk0
    )
    assert (hdr2.frame_type, hdr2.file_id, hdr2.chunk_index, hdr2.is_final, d2) == (
        FRAME_DATA, file_id, 1, True, c2h_chunk1
    )

    # Every attack vector failed closed in JS
    for name, rejected in result["attacks"].items():
        assert rejected is True, f"JS failed to reject attack vector: {name}"
