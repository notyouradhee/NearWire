import hashlib
import json
import math
import os
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient
import pytest
from starlette.websockets import WebSocketDisconnect

from nearwire import __version__
from nearwire.core.crypto import (
    SessionChannel,
    b64url_decode,
    b64url_encode,
    compute_handshake_proof,
    compute_sas,
    compute_transcript_hash,
    derive_session_keys,
    generate_x25519_keypair,
    x25519_shared_secret,
)
from nearwire.core.framing import FRAME_CONTROL, FRAME_DATA
from nearwire.server.app import create_app
from nearwire.server.security import HandshakeRateLimiter, TransferLimits


def _parse_pairing_fragment(pairing_url: str) -> tuple[str, bytes, bytes]:
    parsed = urlparse(pairing_url)
    params = parse_qs(parsed.fragment)
    sid = params["sid"][0]
    secret = b64url_decode(params["s"][0])
    host_pub = b64url_decode(params["k"][0])
    return sid, secret, host_pub


def _pair_and_confirm(client: TestClient, ws, sid: str, secret: bytes, host_pub: bytes, approve: bool = True):
    client_priv, client_pub = generate_x25519_keypair()
    proof = compute_handshake_proof(secret, client_pub)
    ws.send_text(
        json.dumps(
            {
                "type": "CLIENT_HELLO",
                "session_id": sid,
                "device_name": "Test Phone",
                "client_public_key": b64url_encode(client_pub),
                "proof": b64url_encode(proof),
            }
        )
    )
    server_hello = json.loads(ws.receive_text())
    assert server_hello["type"] == "SERVER_HELLO"
    assert b64url_decode(server_hello["host_public_key"]) == host_pub
    assert "mobile_receive_warn_bytes" in server_hello

    shared = x25519_shared_secret(client_priv, host_pub)
    th = compute_transcript_hash(host_pub, client_pub, sid)
    keys = derive_session_keys(shared, secret, th)
    client_sas = compute_sas(keys.sas_key, th)

    if approve:
        resp = client.post(f"/api/v1/sessions/{sid}/approve")
        assert resp.status_code == 200
        confirmed = json.loads(ws.receive_text())
        assert confirmed["type"] == "SAS_CONFIRMED"
    else:
        resp = client.post(f"/api/v1/sessions/{sid}/reject")
        assert resp.status_code == 200

    return SessionChannel.for_client(sid, keys), client_sas


def _make_app_and_client(tmp_path, limits=None, rate_limiter=None):
    application = create_app(upload_dir=str(tmp_path), limits=limits, rate_limiter=rate_limiter)
    client = TestClient(application, client=("127.0.0.1", 50000))
    return application, client


def test_health_and_static_assets(tmp_path):
    _, client = _make_app_and_client(tmp_path)
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "version": __version__}

    index = client.get("/")
    assert index.status_code == 200
    assert "text/html" in index.headers["content-type"]

    assert client.get("/js/crypto.js").status_code == 200
    assert client.get("/js/vendor/noble.js").status_code == 200


def test_host_header_blocks_dns_rebinding(tmp_path):
    _, client = _make_app_and_client(tmp_path)
    assert client.get("/api/v1/health", headers={"Host": "attacker.evil"}).status_code == 400


def test_loopback_only_session_endpoints(tmp_path):
    application = create_app(upload_dir=str(tmp_path))
    loopback = TestClient(application, client=("127.0.0.1", 50000))
    lan_client = TestClient(application, client=("192.168.1.50", 50000))

    assert lan_client.post("/api/v1/sessions").status_code == 403
    created = loopback.post("/api/v1/sessions")
    assert created.status_code == 200
    sid = created.json()["session_id"]

    assert lan_client.get(f"/api/v1/sessions/{sid}").status_code == 403
    assert lan_client.post(f"/api/v1/sessions/{sid}/approve").status_code == 403
    assert lan_client.post(f"/api/v1/sessions/{sid}/reject").status_code == 403
    assert loopback.get(f"/api/v1/sessions/{sid}").status_code == 200


def test_encrypted_file_upload_and_download_e2e(tmp_path):
    application, client = _make_app_and_client(tmp_path)
    created = client.post("/api/v1/sessions").json()
    sid, secret, host_pub = _parse_pairing_fragment(created["pairing_url"])

    filename = "encrypted_sample.bin"
    payload = os.urandom(200_000)
    expected_hash = hashlib.sha256(payload).hexdigest()
    chunk_size = 65536
    total_chunks = math.ceil(len(payload) / chunk_size)

    # Plant a stray .part file to confirm LIST_FILES hides it
    (tmp_path / ".inprogress.part").write_bytes(b"temp")

    with client.websocket_connect(f"/ws/{sid}") as ws:
        channel, client_sas = _pair_and_confirm(client, ws, sid, secret, host_pub, approve=True)
        host_secrets = application.state.session_manager.get_secrets(sid)
        assert host_secrets.sas_code == client_sas

        # Upload via encrypted manifest + encrypted data frames + TRANSFER_DONE with SHA-256
        ws.send_bytes(
            channel.encrypt_control(
                {
                    "type": "FILE_MANIFEST",
                    "files": [
                        {
                            "file_id": 1,
                            "name": filename,
                            "size_bytes": len(payload),
                            "chunk_size": chunk_size,
                            "total_chunks": total_chunks,
                        }
                    ],
                }
            )
        )
        hdr, accept_msg = channel.decrypt(ws.receive_bytes())
        assert hdr.frame_type == FRAME_CONTROL
        assert accept_msg == {"type": "FILE_ACCEPT", "file_id": 1}

        for idx in range(total_chunks):
            chunk = payload[idx * chunk_size : (idx + 1) * chunk_size]
            ws.send_bytes(channel.encrypt_data(1, idx, chunk, is_final=(idx == total_chunks - 1)))

        ws.send_bytes(channel.encrypt_control({"type": "TRANSFER_DONE", "file_id": 1, "sha256": expected_hash}))

        hdr, done_msg = channel.decrypt(ws.receive_bytes())
        assert hdr.frame_type == FRAME_CONTROL
        assert done_msg == {
            "type": "TRANSFER_DONE",
            "file_id": 1,
            "saved_name": filename,
            "sha256": expected_hash,
        }

        saved_path = tmp_path / filename
        assert saved_path.exists()
        assert hashlib.sha256(saved_path.read_bytes()).hexdigest() == expected_hash

        # Encrypted LIST_FILES hides .part files
        ws.send_bytes(channel.encrypt_control({"type": "LIST_FILES"}))
        hdr, list_msg = channel.decrypt(ws.receive_bytes())
        assert hdr.frame_type == FRAME_CONTROL
        assert list_msg == {"type": "FILE_LIST", "files": [filename]}

        # Encrypted DOWNLOAD_REQUEST verifies SHA-256 on TRANSFER_DONE
        ws.send_bytes(channel.encrypt_control({"type": "DOWNLOAD_REQUEST", "filename": filename, "file_id": 2}))
        hdr, manifest = channel.decrypt(ws.receive_bytes())
        assert hdr.frame_type == FRAME_CONTROL and manifest["type"] == "FILE_MANIFEST"
        received = bytearray()
        while True:
            hdr, body = channel.decrypt(ws.receive_bytes())
            if hdr.frame_type == FRAME_DATA:
                received.extend(body)
            elif hdr.frame_type == FRAME_CONTROL:
                assert body == {"type": "TRANSFER_DONE", "file_id": 2, "sha256": expected_hash}
                break
        assert hashlib.sha256(received).hexdigest() == expected_hash


def test_upload_collision_auto_renames(tmp_path):
    _, client = _make_app_and_client(tmp_path)
    created = client.post("/api/v1/sessions").json()
    sid, secret, host_pub = _parse_pairing_fragment(created["pairing_url"])

    p1 = b"first version"
    p2 = b"second version"
    with client.websocket_connect(f"/ws/{sid}") as ws:
        channel, _ = _pair_and_confirm(client, ws, sid, secret, host_pub, approve=True)

        for fid, data in [(1, p1), (2, p2)]:
            sha = hashlib.sha256(data).hexdigest()
            ws.send_bytes(
                channel.encrypt_control(
                    {
                        "type": "FILE_MANIFEST",
                        "files": [{"file_id": fid, "name": "sample.bin", "size_bytes": len(data), "total_chunks": 1}],
                    }
                )
            )
            channel.decrypt(ws.receive_bytes())
            ws.send_bytes(channel.encrypt_data(fid, 0, data, is_final=True))
            ws.send_bytes(channel.encrypt_control({"type": "TRANSFER_DONE", "file_id": fid, "sha256": sha}))
            _, done = channel.decrypt(ws.receive_bytes())
            expected_name = "sample.bin" if fid == 1 else "sample (1).bin"
            assert done["saved_name"] == expected_name

    assert (tmp_path / "sample.bin").read_bytes() == p1
    assert (tmp_path / "sample (1).bin").read_bytes() == p2


def test_upload_hash_mismatch_fails_closed_and_deletes_part(tmp_path):
    application, client = _make_app_and_client(tmp_path)
    created = client.post("/api/v1/sessions").json()
    sid, secret, host_pub = _parse_pairing_fragment(created["pairing_url"])

    data = b"authentic bytes"
    with client.websocket_connect(f"/ws/{sid}") as ws:
        channel, _ = _pair_and_confirm(client, ws, sid, secret, host_pub, approve=True)
        ws.send_bytes(
            channel.encrypt_control(
                {
                    "type": "FILE_MANIFEST",
                    "files": [{"file_id": 1, "name": "corrupt.bin", "size_bytes": len(data), "total_chunks": 1}],
                }
            )
        )
        channel.decrypt(ws.receive_bytes())
        ws.send_bytes(channel.encrypt_data(1, 0, data, is_final=True))
        ws.send_bytes(channel.encrypt_control({"type": "TRANSFER_DONE", "file_id": 1, "sha256": "f" * 64}))
        hdr, err = channel.decrypt(ws.receive_bytes())
        assert hdr.frame_type == FRAME_CONTROL
        assert err["type"] == "ERROR"
        assert err["code"] == "HASH_MISMATCH"
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_bytes()
        assert exc_info.value.code == 1008

    assert application.state.session_manager.get_session(sid).status == "FAILED"
    assert list(tmp_path.iterdir()) == []


def test_manifest_caps_enforced(tmp_path):
    limits = TransferLimits(max_files_per_manifest=1, max_file_size_bytes=50)
    _, client = _make_app_and_client(tmp_path, limits=limits)
    created = client.post("/api/v1/sessions").json()
    sid, secret, host_pub = _parse_pairing_fragment(created["pairing_url"])

    with client.websocket_connect(f"/ws/{sid}") as ws:
        channel, _ = _pair_and_confirm(client, ws, sid, secret, host_pub, approve=True)

        # Too many files in manifest
        ws.send_bytes(
            channel.encrypt_control(
                {
                    "type": "FILE_MANIFEST",
                    "files": [
                        {"file_id": 1, "name": "a.bin", "size_bytes": 10, "total_chunks": 1},
                        {"file_id": 2, "name": "b.bin", "size_bytes": 10, "total_chunks": 1},
                    ],
                }
            )
        )
        _, err1 = channel.decrypt(ws.receive_bytes())
        assert err1["code"] == "LIMIT_EXCEEDED"

        # Single file exceeds max_file_size_bytes
        ws.send_bytes(
            channel.encrypt_control(
                {
                    "type": "FILE_MANIFEST",
                    "files": [{"file_id": 1, "name": "huge.bin", "size_bytes": 100, "total_chunks": 1}],
                }
            )
        )
        _, err2 = channel.decrypt(ws.receive_bytes())
        assert err2["code"] == "LIMIT_EXCEEDED"

    assert list(tmp_path.iterdir()) == []


def test_handshake_rate_limiting_blocks_repeated_failures(tmp_path):
    limiter = HandshakeRateLimiter(max_failures=2, window_seconds=60.0, cooldown_seconds=300.0)
    _, client = _make_app_and_client(tmp_path, rate_limiter=limiter)
    _, client_pub = generate_x25519_keypair()

    for _ in range(2):
        sid = client.post("/api/v1/sessions").json()["session_id"]
        with client.websocket_connect(f"/ws/{sid}") as ws:
            ws.send_text(
                json.dumps(
                    {
                        "type": "CLIENT_HELLO",
                        "session_id": sid,
                        "device_name": "Attacker",
                        "client_public_key": b64url_encode(client_pub),
                        "proof": b64url_encode(b"\x00" * 32),
                    }
                )
            )
            err = json.loads(ws.receive_text())
            assert err["code"] == "HANDSHAKE_FAILED"

    # Third attempt is immediately rate-limited
    sid3 = client.post("/api/v1/sessions").json()["session_id"]
    with client.websocket_connect(f"/ws/{sid3}") as ws:
        err = json.loads(ws.receive_text())
        assert err["code"] == "RATE_LIMITED"


def test_encrypted_upload_rejects_path_traversal(tmp_path):
    _, client = _make_app_and_client(tmp_path)
    created = client.post("/api/v1/sessions").json()
    sid, secret, host_pub = _parse_pairing_fragment(created["pairing_url"])

    with client.websocket_connect(f"/ws/{sid}") as ws:
        channel, _ = _pair_and_confirm(client, ws, sid, secret, host_pub, approve=True)
        ws.send_bytes(
            channel.encrypt_control(
                {
                    "type": "FILE_MANIFEST",
                    "files": [{"file_id": 1, "name": "../evil.txt", "size_bytes": 5, "total_chunks": 1}],
                }
            )
        )
        hdr, err = channel.decrypt(ws.receive_bytes())
        assert hdr.frame_type == FRAME_CONTROL
        assert err["type"] == "ERROR"
        assert err["code"] == "INVALID_FILENAME"

    assert list(tmp_path.iterdir()) == []


def test_bad_handshake_proof_fails_closed(tmp_path):
    application, client = _make_app_and_client(tmp_path)
    created = client.post("/api/v1/sessions").json()
    sid, _, _ = _parse_pairing_fragment(created["pairing_url"])
    _, client_pub = generate_x25519_keypair()

    with client.websocket_connect(f"/ws/{sid}") as ws:
        ws.send_text(
            json.dumps(
                {
                    "type": "CLIENT_HELLO",
                    "session_id": sid,
                    "device_name": "Attacker",
                    "client_public_key": b64url_encode(client_pub),
                    "proof": b64url_encode(b"\x00" * 32),
                }
            )
        )
        err = json.loads(ws.receive_text())
        assert err["type"] == "ERROR"
        assert err["code"] == "HANDSHAKE_FAILED"

    assert application.state.session_manager.get_session(sid).status == "FAILED"


def test_sas_rejection_fails_closed(tmp_path):
    application, client = _make_app_and_client(tmp_path)
    created = client.post("/api/v1/sessions").json()
    sid, secret, host_pub = _parse_pairing_fragment(created["pairing_url"])

    with client.websocket_connect(f"/ws/{sid}") as ws:
        _pair_and_confirm(client, ws, sid, secret, host_pub, approve=False)
        err = json.loads(ws.receive_text())
        assert err["type"] == "ERROR"
        assert err["code"] == "SAS_REJECTED"

    assert application.state.session_manager.get_session(sid).status == "FAILED"


def test_data_before_sas_confirmed_fails_closed(tmp_path):
    application, client = _make_app_and_client(tmp_path)
    created = client.post("/api/v1/sessions").json()
    sid, secret, host_pub = _parse_pairing_fragment(created["pairing_url"])

    with client.websocket_connect(f"/ws/{sid}") as ws:
        _, client_pub = generate_x25519_keypair()
        proof = compute_handshake_proof(secret, client_pub)
        ws.send_text(
            json.dumps(
                {
                    "type": "CLIENT_HELLO",
                    "session_id": sid,
                    "device_name": "Impatient",
                    "client_public_key": b64url_encode(client_pub),
                    "proof": b64url_encode(proof),
                }
            )
        )
        hello = json.loads(ws.receive_text())
        assert hello["type"] == "SERVER_HELLO"
        # Send premature binary frame before host approves SAS
        ws.send_bytes(b"premature-data")
        err = json.loads(ws.receive_text())
        assert err["type"] == "ERROR"
        assert err["code"] == "PROTOCOL_VIOLATION"

    assert application.state.session_manager.get_session(sid).status == "FAILED"


def test_plaintext_after_auth_fails_closed(tmp_path):
    application, client = _make_app_and_client(tmp_path)
    created = client.post("/api/v1/sessions").json()
    sid, secret, host_pub = _parse_pairing_fragment(created["pairing_url"])

    with client.websocket_connect(f"/ws/{sid}") as ws:
        _pair_and_confirm(client, ws, sid, secret, host_pub, approve=True)
        ws.send_text(json.dumps({"type": "LIST_FILES"}))
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_bytes()
        assert exc_info.value.code == 1008

    assert application.state.session_manager.get_session(sid).status == "FAILED"


def test_tampered_chunk_over_ws_fails_closed_and_cleans_partial(tmp_path):
    application, client = _make_app_and_client(tmp_path)
    created = client.post("/api/v1/sessions").json()
    sid, secret, host_pub = _parse_pairing_fragment(created["pairing_url"])

    with client.websocket_connect(f"/ws/{sid}") as ws:
        channel, _ = _pair_and_confirm(client, ws, sid, secret, host_pub, approve=True)
        ws.send_bytes(
            channel.encrypt_control(
                {
                    "type": "FILE_MANIFEST",
                    "files": [{"file_id": 1, "name": "tampered.bin", "size_bytes": 100, "total_chunks": 2}],
                }
            )
        )
        channel.decrypt(ws.receive_bytes())
        bad_chunk = bytearray(channel.encrypt_data(1, 0, b"a" * 50, is_final=False))
        bad_chunk[15] ^= 0xFF
        ws.send_bytes(bytes(bad_chunk))
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_bytes()
        assert exc_info.value.code == 1008

    assert application.state.session_manager.get_session(sid).status == "FAILED"
    assert list(tmp_path.iterdir()) == []


def test_replayed_chunk_over_ws_fails_closed(tmp_path):
    application, client = _make_app_and_client(tmp_path)
    created = client.post("/api/v1/sessions").json()
    sid, secret, host_pub = _parse_pairing_fragment(created["pairing_url"])

    with client.websocket_connect(f"/ws/{sid}") as ws:
        channel, _ = _pair_and_confirm(client, ws, sid, secret, host_pub, approve=True)
        ws.send_bytes(
            channel.encrypt_control(
                {
                    "type": "FILE_MANIFEST",
                    "files": [{"file_id": 1, "name": "replayed.bin", "size_bytes": 100, "total_chunks": 2}],
                }
            )
        )
        channel.decrypt(ws.receive_bytes())
        chunk0 = channel.encrypt_data(1, 0, b"a" * 50, is_final=False)
        ws.send_bytes(chunk0)
        ws.send_bytes(chunk0)  # replay
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_bytes()
        assert exc_info.value.code == 1008

    assert application.state.session_manager.get_session(sid).status == "FAILED"
    assert list(tmp_path.iterdir()) == []


def test_truncated_upload_without_final_flag_fails_closed_and_cleans_partial(tmp_path):
    application, client = _make_app_and_client(tmp_path)
    created = client.post("/api/v1/sessions").json()
    sid, secret, host_pub = _parse_pairing_fragment(created["pairing_url"])

    with client.websocket_connect(f"/ws/{sid}") as ws:
        channel, _ = _pair_and_confirm(client, ws, sid, secret, host_pub, approve=True)
        ws.send_bytes(
            channel.encrypt_control(
                {
                    "type": "FILE_MANIFEST",
                    "files": [{"file_id": 1, "name": "trunc.bin", "size_bytes": 100, "total_chunks": 2}],
                }
            )
        )
        channel.decrypt(ws.receive_bytes())
        ws.send_bytes(channel.encrypt_data(1, 0, b"a" * 50, is_final=False))
        # Claim done without sending chunk 1 / FLAG_FINAL
        ws.send_bytes(channel.encrypt_control({"type": "TRANSFER_DONE", "file_id": 1}))
        _, err = channel.decrypt(ws.receive_bytes())
        assert err["code"] == "TRUNCATION_DETECTED"
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_bytes()
        assert exc_info.value.code == 1008

    assert application.state.session_manager.get_session(sid).status == "FAILED"
    assert list(tmp_path.iterdir()) == []


def test_encrypted_text_sync_bidirectional(tmp_path):
    limits = TransferLimits(max_text_bytes=128)
    application = create_app(upload_dir=str(tmp_path), limits=limits)
    loopback = TestClient(application, client=("127.0.0.1", 50000))
    lan_client = TestClient(application, client=("192.168.1.50", 50000))

    created = loopback.post("/api/v1/sessions").json()
    sid, secret, host_pub = _parse_pairing_fragment(created["pairing_url"])

    with loopback.websocket_connect(f"/ws/{sid}") as ws:
        channel, _ = _pair_and_confirm(loopback, ws, sid, secret, host_pub, approve=True)

        # Phone -> Desktop encrypted text message
        ws.send_bytes(channel.encrypt_control({"type": "TEXT_MESSAGE", "text": "https://example.com"}))
        hdr, ack = channel.decrypt(ws.receive_bytes())
        assert hdr.frame_type == FRAME_CONTROL
        assert ack == {"type": "TEXT_ACK", "length": len("https://example.com")}

        # Loopback inbox returns it; LAN client gets 403
        assert lan_client.get(f"/api/v1/sessions/{sid}/messages").status_code == 403
        inbox = loopback.get(f"/api/v1/sessions/{sid}/messages")
        assert inbox.status_code == 200
        msgs = inbox.json()["messages"]
        assert len(msgs) == 1 and msgs[0]["text"] == "https://example.com"

        # Oversized text rejected with LIMIT_EXCEEDED
        ws.send_bytes(channel.encrypt_control({"type": "TEXT_MESSAGE", "text": "x" * 200}))
        _, err = channel.decrypt(ws.receive_bytes())
        assert err["code"] == "LIMIT_EXCEEDED"

        # Desktop -> Phone encrypted text push via loopback API
        assert lan_client.post(f"/api/v1/sessions/{sid}/text", json={"text": "hi"}).status_code == 403
        assert loopback.post(f"/api/v1/sessions/{sid}/text", json={"text": "x" * 200}).status_code == 413
        queued = loopback.post(f"/api/v1/sessions/{sid}/text", json={"text": "copied from desktop"})
        assert queued.status_code == 200
        hdr, pushed = channel.decrypt(ws.receive_bytes())
        assert hdr.frame_type == FRAME_CONTROL
        assert pushed == {"type": "TEXT_MESSAGE", "text": "copied from desktop"}
