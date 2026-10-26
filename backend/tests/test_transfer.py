import os
import json
import hashlib
import pytest
from fastapi.testclient import TestClient
from backend.main import app, UPLOAD_DIR

client = TestClient(app)


def test_read_main():
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]


def test_websocket_tracer():
    with client.websocket_connect("/ws/transfer") as websocket:
        websocket.send_bytes(b"tracer payload")
        data = websocket.receive_bytes()
        assert data == b"Ack: tracer payload"


def test_file_upload():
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

    saved_path = os.path.join(UPLOAD_DIR, filename)
    assert os.path.exists(saved_path)
    with open(saved_path, "rb") as f:
        saved_data = f.read()
    assert hashlib.sha256(saved_data).hexdigest() == expected_hash


def test_file_download():
    filename = "test_download.bin"
    payload = os.urandom(150_000)
    expected_hash = hashlib.sha256(payload).hexdigest()
    saved_path = os.path.join(UPLOAD_DIR, filename)
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    with open(saved_path, "wb") as f:
        f.write(payload)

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
