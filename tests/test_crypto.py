import pytest

from nearwire.core.crypto import (
    PREFIX_C2H,
    PREFIX_H2C,
    CryptoError,
    DirectionalCipher,
    SessionChannel,
    b64url_decode,
    b64url_encode,
    build_nonce,
    compute_handshake_proof,
    compute_sas,
    compute_transcript_hash,
    derive_session_keys,
    generate_pairing_secret,
    generate_x25519_keypair,
    verify_handshake_proof,
    x25519_public_from_private,
    x25519_shared_secret,
)
from nearwire.core.framing import FLAG_FINAL, FLAG_NONE, FRAME_CONTROL, FRAME_DATA


def _make_paired_channels(session_id: str = "sess-001"):
    secret = generate_pairing_secret()
    host_priv, host_pub = generate_x25519_keypair()
    client_priv, client_pub = generate_x25519_keypair()

    host_shared = x25519_shared_secret(host_priv, client_pub)
    client_shared = x25519_shared_secret(client_priv, host_pub)
    assert host_shared == client_shared

    host_th = compute_transcript_hash(host_pub, client_pub, session_id)
    client_th = compute_transcript_hash(host_pub, client_pub, session_id)
    assert host_th == client_th

    host_keys = derive_session_keys(host_shared, secret, host_th)
    client_keys = derive_session_keys(client_shared, secret, client_th)
    assert host_keys == client_keys

    host_sas = compute_sas(host_keys.sas_key, host_th)
    client_sas = compute_sas(client_keys.sas_key, client_th)
    assert host_sas == client_sas
    assert len(host_sas) == 6 and host_sas.isdigit()

    return (
        SessionChannel.for_host(session_id, host_keys),
        SessionChannel.for_client(session_id, client_keys),
        host_keys,
        secret,
        client_pub,
    )


def test_b64url_roundtrip_and_invalid():
    raw = b"\xfb\xff\xfe\x00\x01\x02"
    enc = b64url_encode(raw)
    assert "=" not in enc
    assert b64url_decode(enc) == raw
    assert b64url_decode(enc + "==") == raw
    with pytest.raises(CryptoError):
        b64url_decode("not!valid!base64$$$")


def test_handshake_key_derivation_and_proof():
    _, _, keys, secret, client_pub = _make_paired_channels("session-xyz")
    assert len(keys.k_c2h) == 32
    assert len(keys.k_h2c) == 32
    assert len(keys.sas_key) == 32
    assert len({keys.k_c2h, keys.k_h2c, keys.sas_key}) == 3

    proof = compute_handshake_proof(secret, client_pub)
    assert verify_handshake_proof(secret, client_pub, proof) is True
    assert verify_handshake_proof(b"\x00" * 16, client_pub, proof) is False
    assert verify_handshake_proof(secret, b"\x01" * 32, proof) is False


def test_x25519_public_from_private_and_low_order_rejected():
    priv, pub = generate_x25519_keypair()
    assert x25519_public_from_private(priv) == pub

    with pytest.raises(CryptoError):
        x25519_shared_secret(priv, b"\x00" * 32)
    with pytest.raises(CryptoError):
        x25519_shared_secret(priv, b"\x01" * 31)


def test_nonce_uniqueness_and_direction_separation():
    n0_c2h = build_nonce(PREFIX_C2H, 0)
    n1_c2h = build_nonce(PREFIX_C2H, 1)
    n0_h2c = build_nonce(PREFIX_H2C, 0)
    assert len(n0_c2h) == 12
    assert n0_c2h != n1_c2h
    assert n0_c2h != n0_h2c

    with pytest.raises(CryptoError):
        build_nonce(b"BAD", 0)
    with pytest.raises(CryptoError):
        build_nonce(PREFIX_C2H, -1)


def test_bidirectional_data_and_control_roundtrip():
    host_ch, client_ch, _, _, _ = _make_paired_channels("bidi-1")

    manifest = {"type": "FILE_MANIFEST", "files": [{"file_id": 1, "name": "a.bin"}]}
    f_ctrl = client_ch.encrypt_control(manifest)
    hdr, decoded = host_ch.decrypt(f_ctrl)
    assert hdr.frame_type == FRAME_CONTROL
    assert decoded == manifest

    f_accept = host_ch.encrypt_control({"type": "FILE_ACCEPT", "file_id": 1})
    hdr, decoded = client_ch.decrypt(f_accept)
    assert hdr.frame_type == FRAME_CONTROL
    assert decoded == {"type": "FILE_ACCEPT", "file_id": 1}

    f0 = client_ch.encrypt_data(1, 0, b"first chunk", is_final=False)
    f1 = client_ch.encrypt_data(1, 1, b"last chunk", is_final=True)
    h0, d0 = host_ch.decrypt(f0)
    h1, d1 = host_ch.decrypt(f1)
    assert (h0.file_id, h0.chunk_index, h0.is_final, d0) == (1, 0, False, b"first chunk")
    assert (h1.file_id, h1.chunk_index, h1.is_final, d1) == (1, 1, True, b"last chunk")


def test_tamper_ciphertext_fails_closed():
    host_ch, client_ch, _, _, _ = _make_paired_channels("tamper-ct")
    frame = bytearray(client_ch.encrypt_data(1, 0, b"secret payload"))
    frame[15] ^= 0x01
    with pytest.raises(CryptoError):
        host_ch.decrypt(bytes(frame))


def test_tamper_tag_fails_closed():
    host_ch, client_ch, _, _, _ = _make_paired_channels("tamper-tag")
    frame = bytearray(client_ch.encrypt_data(1, 0, b"secret payload"))
    frame[-1] ^= 0x80
    with pytest.raises(CryptoError):
        host_ch.decrypt(bytes(frame))


def test_tamper_header_aad_fails_closed():
    host_ch, client_ch, _, _, _ = _make_paired_channels("tamper-aad")
    frame = bytearray(client_ch.encrypt_data(1, 0, b"secret payload", is_final=False))
    frame[13] = FLAG_FINAL  # flip final flag in header
    with pytest.raises(CryptoError):
        host_ch.decrypt(bytes(frame))


def test_replay_fails_closed():
    host_ch, client_ch, _, _, _ = _make_paired_channels("replay")
    frame = client_ch.encrypt_data(1, 0, b"chunk 0")
    assert host_ch.decrypt(frame)[1] == b"chunk 0"
    with pytest.raises(CryptoError):
        host_ch.decrypt(frame)


def test_reordering_fails_closed():
    host_ch, client_ch, _, _, _ = _make_paired_channels("reorder")
    f0 = client_ch.encrypt_data(1, 0, b"chunk 0")
    f1 = client_ch.encrypt_data(1, 1, b"chunk 1")
    with pytest.raises(CryptoError):
        host_ch.decrypt(f1)
    # Failed decrypt must not have consumed counter 0
    assert host_ch.decrypt(f0)[1] == b"chunk 0"
    assert host_ch.decrypt(f1)[1] == b"chunk 1"


def test_truncation_fails_closed():
    host_ch, client_ch, _, _, _ = _make_paired_channels("truncate")
    frame = client_ch.encrypt_data(1, 0, b"some longer payload bytes")
    with pytest.raises(CryptoError):
        host_ch.decrypt(frame[:-1])
    with pytest.raises(CryptoError):
        host_ch.decrypt(frame[:10])


def test_cross_session_replay_fails_closed():
    _, _, keys, _, _ = _make_paired_channels("session-A")
    sender = DirectionalCipher(keys.k_c2h, PREFIX_C2H, "session-A")
    wrong_receiver = DirectionalCipher(keys.k_c2h, PREFIX_C2H, "session-B")
    frame = sender.encrypt_frame(FRAME_DATA, 1, 0, FLAG_NONE, b"hello")
    with pytest.raises(CryptoError):
        wrong_receiver.decrypt_frame(frame)
