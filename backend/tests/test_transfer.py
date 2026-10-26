import pytest
from fastapi.testclient import TestClient
from backend.main import app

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
