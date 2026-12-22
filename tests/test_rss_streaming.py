"""Isolated daemon subprocess tests proving flat (<100 MB) RSS on streaming transfers."""

import asyncio
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlparse
import urllib.request

import pytest
import websockets

from nearwire.core.crypto import (
    SessionChannel,
    b64url_decode,
    b64url_encode,
    compute_handshake_proof,
    compute_transcript_hash,
    derive_session_keys,
    generate_x25519_keypair,
    x25519_shared_secret,
)
from nearwire.core.framing import FRAME_CONTROL

_WORKER_SCRIPT = r"""
import sys
import uvicorn
from fastapi import Request
from nearwire.core.transfer import get_process_rss_bytes
from nearwire.server.app import create_app
from nearwire.server.security import TransferLimits

upload_dir = sys.argv[1]
port = int(sys.argv[2])
max_bytes = 4 * 1024 * 1024 * 1024

app = create_app(
    upload_dir=upload_dir,
    allowed_hosts={"127.0.0.1", f"127.0.0.1:{port}"},
    limits=TransferLimits(max_file_size_bytes=max_bytes, max_total_session_bytes=max_bytes),
)
config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
server = uvicorn.Server(config)

@app.get("/_test/rss")
async def _test_rss(request: Request):
    cur, peak = get_process_rss_bytes()
    return {"current_bytes": cur, "peak_bytes": peak}

@app.post("/_test/shutdown")
async def _test_shutdown():
    server.should_exit = True
    return {"ok": True}

server.run()
"""


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=5.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _post_json(url: str) -> dict:
    req = urllib.request.Request(url, method="POST", data=b"")
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _wait_for_server(port: int, proc: subprocess.Popen, timeout: float = 15.0) -> None:
    url = f"http://127.0.0.1:{port}/api/v1/health"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Daemon worker exited prematurely with code {proc.returncode}")
        try:
            with urllib.request.urlopen(url, timeout=0.5) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"Daemon worker did not become ready within {timeout}s")


async def _stream_upload_encrypted(port: int, total_bytes: int, chunk_bytes: int, filename: str) -> tuple[str, str]:
    created = await asyncio.to_thread(_post_json, f"http://127.0.0.1:{port}/api/v1/sessions")
    parsed = urlparse(created["pairing_url"])
    params = parse_qs(parsed.fragment)
    sid = params["sid"][0]
    secret = b64url_decode(params["s"][0])
    host_pub = b64url_decode(params["k"][0])

    total_chunks = math.ceil(total_bytes / chunk_bytes)
    # Reuse a single chunk buffer so client memory also stays flat
    reusable_chunk = bytes(chunk_bytes)
    hasher = hashlib.sha256()

    async with websockets.connect(f"ws://127.0.0.1:{port}/ws/{sid}", max_size=None) as ws:
        client_priv, client_pub = generate_x25519_keypair()
        proof = compute_handshake_proof(secret, client_pub)
        await ws.send(
            json.dumps(
                {
                    "type": "CLIENT_HELLO",
                    "session_id": sid,
                    "device_name": "RSS Test Client",
                    "client_public_key": b64url_encode(client_pub),
                    "proof": b64url_encode(proof),
                }
            )
        )
        hello = json.loads(await ws.recv())
        assert hello["type"] == "SERVER_HELLO"

        shared = x25519_shared_secret(client_priv, host_pub)
        th = compute_transcript_hash(host_pub, client_pub, sid)
        keys = derive_session_keys(shared, secret, th)
        channel = SessionChannel.for_client(sid, keys)

        await asyncio.to_thread(_post_json, f"http://127.0.0.1:{port}/api/v1/sessions/{sid}/approve")
        confirmed = json.loads(await ws.recv())
        assert confirmed["type"] == "SAS_CONFIRMED"

        await ws.send(
            channel.encrypt_control(
                {
                    "type": "FILE_MANIFEST",
                    "files": [
                        {
                            "file_id": 1,
                            "name": filename,
                            "size_bytes": total_bytes,
                            "chunk_size": chunk_bytes,
                            "total_chunks": total_chunks,
                        }
                    ],
                }
            )
        )
        hdr, accept = channel.decrypt(await ws.recv())
        assert hdr.frame_type == FRAME_CONTROL and accept["type"] == "FILE_ACCEPT"

        remaining = total_bytes
        for idx in range(total_chunks):
            chunk = reusable_chunk if remaining >= chunk_bytes else reusable_chunk[:remaining]
            hasher.update(chunk)
            await ws.send(channel.encrypt_data(1, idx, chunk, is_final=(idx == total_chunks - 1)))
            remaining -= len(chunk)

        expected_sha256 = hasher.hexdigest()
        await ws.send(channel.encrypt_control({"type": "TRANSFER_DONE", "file_id": 1, "sha256": expected_sha256}))
        hdr, done = channel.decrypt(await ws.recv())
        assert hdr.frame_type == FRAME_CONTROL and done["type"] == "TRANSFER_DONE"
        assert done["sha256"] == expected_sha256
        return done["saved_name"], expected_sha256


def _run_daemon_rss_transfer(total_bytes: int, chunk_bytes: int, tmp_path: Path) -> tuple[float, float, str]:
    port = _find_free_port()
    filename = f"rss_{total_bytes}.bin"
    proc = subprocess.Popen(
        [sys.executable, "-c", _WORKER_SCRIPT, str(tmp_path), str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    saved_path = None
    try:
        _wait_for_server(port, proc)
        saved_name, sha256_hex = asyncio.run(_stream_upload_encrypted(port, total_bytes, chunk_bytes, filename))
        rss = _get_json(f"http://127.0.0.1:{port}/_test/rss")

        saved_path = tmp_path / saved_name
        assert saved_path.exists()
        assert saved_path.stat().st_size == total_bytes
        assert not [p for p in tmp_path.iterdir() if p.name.endswith(".part")]

        current_mb = rss["current_bytes"] / (1024 * 1024)
        peak_mb = rss["peak_bytes"] / (1024 * 1024)
        return current_mb, peak_mb, sha256_hex
    finally:
        try:
            _post_json(f"http://127.0.0.1:{port}/_test/shutdown")
        except Exception:
            pass
        try:
            proc.wait(timeout=10.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)
        if saved_path is not None and saved_path.exists():
            os.remove(saved_path)


def test_daemon_rss_under_100mb_16mb_transfer(tmp_path):
    current_mb, peak_mb, _ = _run_daemon_rss_transfer(
        total_bytes=16 * 1024 * 1024,
        chunk_bytes=256 * 1024,
        tmp_path=tmp_path,
    )
    print(f"DAEMON_16MB_RSS: current={current_mb:.2f} MB peak={peak_mb:.2f} MB")
    assert peak_mb < 100.0


@pytest.mark.slow
def test_daemon_rss_under_100mb_2gb_transfer(tmp_path):
    current_mb, peak_mb, _ = _run_daemon_rss_transfer(
        total_bytes=2 * 1024 * 1024 * 1024,
        chunk_bytes=1024 * 1024,
        tmp_path=tmp_path,
    )
    print(f"DAEMON_2GB_RSS: current={current_mb:.2f} MB peak={peak_mb:.2f} MB")
    assert peak_mb < 100.0
