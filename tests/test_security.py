from fastapi import FastAPI, WebSocket
from fastapi.testclient import TestClient
import pytest
from starlette.websockets import WebSocketDisconnect

from nearwire.server.security import HandshakeRateLimiter, HostHeaderMiddleware


def test_handshake_rate_limiter_cooldown_and_reset():
    now = [100.0]
    limiter = HandshakeRateLimiter(
        max_failures=3,
        window_seconds=60.0,
        cooldown_seconds=300.0,
        clock=lambda: now[0],
    )
    ip = "192.168.1.44"
    assert limiter.is_blocked(ip) is False
    assert limiter.record_failure(ip) is False
    now[0] += 10.0
    assert limiter.record_failure(ip) is False
    assert limiter.is_blocked(ip) is False
    now[0] += 10.0
    assert limiter.record_failure(ip) is True
    assert limiter.is_blocked(ip) is True

    # Still blocked inside cooldown
    now[0] += 200.0
    assert limiter.is_blocked(ip) is True

    # Unblocked after cooldown passes
    now[0] += 101.0
    assert limiter.is_blocked(ip) is False

    # Reset clears partial failure count
    assert limiter.record_failure(ip) is False
    assert limiter.record_failure(ip) is False
    limiter.record_success(ip)
    assert limiter.record_failure(ip) is False


def test_handshake_rate_limiter_window_expiry():
    now = [0.0]
    limiter = HandshakeRateLimiter(
        max_failures=2,
        window_seconds=30.0,
        cooldown_seconds=60.0,
        clock=lambda: now[0],
    )
    assert limiter.record_failure("10.0.0.9") is False
    now[0] += 35.0  # first failure falls out of 30s window
    assert limiter.record_failure("10.0.0.9") is False
    assert limiter.is_blocked("10.0.0.9") is False


def test_host_header_middleware_http_and_websocket():
    raw_app = FastAPI()

    @raw_app.get("/ping")
    async def ping():
        return {"ok": True}

    @raw_app.websocket("/ws")
    async def ws_echo(ws: WebSocket):
        await ws.accept()
        await ws.send_text("ok")
        await ws.close()

    guarded = HostHeaderMiddleware(raw_app, allowed_hosts={"127.0.0.1", "192.168.1.50:8000", "localhost", "[::1]"})
    client = TestClient(guarded)

    # Allowed hosts
    assert client.get("/ping", headers={"Host": "127.0.0.1:8000"}).status_code == 200
    assert client.get("/ping", headers={"Host": "192.168.1.50:8000"}).status_code == 200
    assert client.get("/ping", headers={"Host": "localhost:8000"}).status_code == 200
    assert client.get("/ping", headers={"Host": "[::1]:8000"}).status_code == 200

    # Disallowed Host (DNS rebinding) on HTTP
    assert client.get("/ping", headers={"Host": "evil.attacker.com"}).status_code == 400
    # Wrong port on port-pinned entry
    assert client.get("/ping", headers={"Host": "192.168.1.50:9999"}).status_code == 400

    # Disallowed Host on WebSocket
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws", headers={"Host": "evil.attacker.com"}):
            pass
    assert exc_info.value.code == 1008

    # Allowed Host on WebSocket
    with client.websocket_connect("/ws", headers={"Host": "127.0.0.1:8000"}) as ws:
        assert ws.receive_text() == "ok"


@pytest.mark.asyncio
async def test_host_header_middleware_rejects_missing_host():
    sent = []

    async def dummy_app(scope, receive, send):
        sent.append(("app_called",))

    async def capture_send(msg):
        sent.append(msg)

    mw = HostHeaderMiddleware(dummy_app, allowed_hosts={"127.0.0.1"})
    await mw({"type": "http", "headers": []}, None, capture_send)
    assert sent[0]["type"] == "http.response.start"
    assert sent[0]["status"] == 400
