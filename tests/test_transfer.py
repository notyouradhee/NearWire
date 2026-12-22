import hashlib
import json
import os

from fastapi.testclient import TestClient

from nearwire import __version__
from nearwire.server import app as app_module

client = TestClient(app_module.app)


def test_health_endpoint():
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "version": __version__}


def test_read_main():
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]


def test_websocket_tracer():
    with client.websocket_connect("/ws/transfer") as websocket:
        websocket.send_bytes(b"tracer payload")
        data = websocket.receive_bytes()
        assert data == b"Ack: tracer payload"


def test_upload_rejects_path_traversal(tmp_path, monkeypatch):
    monkeypatch.setattr(app_module, "UPLOAD_DIR", str(tmp_path))
    with client.websocket_connect("/ws/transfer") as websocket:
        websocket.send_text(json.dumps({"action": "upload_start", "filename": "../evil.txt", "size": 5}))
        resp = json.loads(websocket.receive_text())
        assert resp["status"] == "error"
        assert "message" in resp
    assert list(tmp_path.iterdir()) == []


def test_file_upload(tmp_path, monkeypatch):
    monkeypatch.setattr(app_module, "UPLOAD_DIR", str(tmp_path))
    filename = "test_upload.bin"
    payload = os.urandom(200_000)  # ~200 KB across multiple 64KB chunks
    expected_hash = hashlib.sha256(payload).hexdigest()

    with client.websocket_connect("/ws/transfer") as websocket:
        websocket.send_text(json.dumps({"action": "upload_start", "filename": filename, "size": len(payload)}))
        resp = json.loads(websocket.receive_text())
        assert resp["status"] == "upload_ready"

        chunk_size = 65536
        for i in range(0, len(payload), chunk_size):
            websocket.send_bytes(payload[i:i + chunk_size])

        websocket.send_text(json.dumps({"action": "upload_end", "filename": filename}))
        resp_end = json.loads(websocket.receive_text())
        assert resp_end["status"] == "upload_complete"

    saved_path = tmp_path / filename
    assert saved_path.exists()
    assert hashlib.sha256(saved_path.read_bytes()).hexdigest() == expected_hash


def test_file_download(tmp_path, monkeypatch):
    monkeypatch.setattr(app_module, "UPLOAD_DIR", str(tmp_path))
    filename = "test_download.bin"
    payload = os.urandom(150_000)
    expected_hash = hashlib.sha256(payload).hexdigest()
    (tmp_path / filename).write_bytes(payload)

    received = bytearray()
    with client.websocket_connect("/ws/transfer") as websocket:
        websocket.send_text(json.dumps({"action": "download_request", "filename": filename}))
        start_msg = json.loads(websocket.receive_text())
        assert start_msg["status"] == "download_start"
        assert start_msg["size"] == len(payload)

        while True:
            msg = websocket.receive()
            if msg.get("text"):
                ctrl = json.loads(msg["text"])
                assert ctrl["status"] == "download_end"
                break
            elif msg.get("bytes"):
                received.extend(msg["bytes"])

    assert hashlib.sha256(received).hexdigest() == expected_hash
