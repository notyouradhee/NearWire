"""Encrypted WebSocket throughput benchmark for NearWire (Phase 2, AES-GCM-256).

Usage:
    python bench/bench_throughput.py --size-mb 32 --chunks 64,256,1024
"""

import argparse
import asyncio
import hashlib
import json
import math
import os
import socket
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlparse
import urllib.request

import uvicorn
import websockets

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


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for_server(port: int, timeout: float = 10.0) -> None:
    url = f"http://127.0.0.1:{port}/api/v1/health"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=0.5) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"Server on port {port} did not become ready within {timeout}s")


def _post_json(url: str) -> dict:
    req = urllib.request.Request(url, method="POST", data=b"")
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _parse_pairing_fragment(pairing_url: str) -> tuple[str, bytes, bytes]:
    parsed = urlparse(pairing_url)
    params = parse_qs(parsed.fragment)
    return params["sid"][0], b64url_decode(params["s"][0]), b64url_decode(params["k"][0])


async def _bench_chunk_size(port: int, upload_dir: str, total_bytes: int, chunk_kib: int) -> tuple[float, float, bool]:
    chunk_bytes = chunk_kib * 1024
    total_chunks = math.ceil(total_bytes / chunk_bytes)
    filename = f"bench_enc_{chunk_kib}k.bin"
    payload = os.urandom(total_bytes)
    expected_sha256 = hashlib.sha256(payload).hexdigest()
    saved_path = os.path.join(upload_dir, filename)

    created = await asyncio.to_thread(_post_json, f"http://127.0.0.1:{port}/api/v1/sessions")
    sid, secret, host_pub = _parse_pairing_fragment(created["pairing_url"])
    uri = f"ws://127.0.0.1:{port}/ws/{sid}"

    try:
        async with websockets.connect(uri, max_size=None) as ws:
            # --- X25519 + HMAC handshake + loopback SAS approval ---
            client_priv, client_pub = generate_x25519_keypair()
            proof = compute_handshake_proof(secret, client_pub)
            await ws.send(
                json.dumps(
                    {
                        "type": "CLIENT_HELLO",
                        "session_id": sid,
                        "device_name": "Benchmark Client",
                        "client_public_key": b64url_encode(client_pub),
                        "proof": b64url_encode(proof),
                    }
                )
            )
            server_hello = json.loads(await ws.recv())
            if server_hello.get("type") != "SERVER_HELLO":
                raise RuntimeError(f"Unexpected SERVER_HELLO: {server_hello}")

            shared = x25519_shared_secret(client_priv, host_pub)
            th = compute_transcript_hash(host_pub, client_pub, sid)
            keys = derive_session_keys(shared, secret, th)
            _ = compute_sas(keys.sas_key, th)
            channel = SessionChannel.for_client(sid, keys)

            await asyncio.to_thread(_post_json, f"http://127.0.0.1:{port}/api/v1/sessions/{sid}/approve")
            confirmed = json.loads(await ws.recv())
            if confirmed.get("type") != "SAS_CONFIRMED":
                raise RuntimeError(f"Unexpected SAS_CONFIRMED: {confirmed}")

            # --- Encrypted Upload ---
            t0 = time.perf_counter()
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
            if hdr.frame_type != FRAME_CONTROL or accept.get("type") != "FILE_ACCEPT":
                raise RuntimeError(f"Unexpected FILE_ACCEPT: {accept}")

            for idx in range(total_chunks):
                offset = idx * chunk_bytes
                chunk = payload[offset : offset + chunk_bytes]
                await ws.send(channel.encrypt_data(1, idx, chunk, is_final=(idx == total_chunks - 1)))

            await ws.send(
                channel.encrypt_control(
                    {
                        "type": "TRANSFER_DONE",
                        "file_id": 1,
                        "sha256": expected_sha256,
                    }
                )
            )

            hdr, done = channel.decrypt(await ws.recv())
            if (
                hdr.frame_type != FRAME_CONTROL
                or done.get("type") != "TRANSFER_DONE"
                or done.get("sha256") != expected_sha256
            ):
                raise RuntimeError(f"Unexpected upload TRANSFER_DONE: {done}")
            upload_elapsed = time.perf_counter() - t0
            upload_mbps = (total_bytes / (1024 * 1024)) / upload_elapsed

            # --- Encrypted Download ---
            hasher = hashlib.sha256()
            t1 = time.perf_counter()
            await ws.send(
                channel.encrypt_control(
                    {
                        "type": "DOWNLOAD_REQUEST",
                        "filename": filename,
                        "file_id": 2,
                        "chunk_size": chunk_bytes,
                    }
                )
            )
            hdr, manifest = channel.decrypt(await ws.recv())
            if hdr.frame_type != FRAME_CONTROL or manifest.get("type") != "FILE_MANIFEST":
                raise RuntimeError(f"Unexpected download FILE_MANIFEST: {manifest}")

            received_bytes = 0
            host_sha256 = ""
            while True:
                hdr, body = channel.decrypt(await ws.recv())
                if hdr.frame_type == FRAME_DATA:
                    hasher.update(body)
                    received_bytes += len(body)
                elif hdr.frame_type == FRAME_CONTROL:
                    if body.get("type") == "TRANSFER_DONE":
                        host_sha256 = body.get("sha256", "")
                        break
                    raise RuntimeError(f"Unexpected download control message: {body}")

            download_elapsed = time.perf_counter() - t1
            download_mbps = (received_bytes / (1024 * 1024)) / download_elapsed
            local_sha256 = hasher.hexdigest()
            integrity_ok = (
                received_bytes == total_bytes
                and local_sha256 == expected_sha256
                and host_sha256 == expected_sha256
            )
            return upload_mbps, download_mbps, integrity_ok
    finally:
        if os.path.exists(saved_path):
            os.remove(saved_path)


async def _run_benchmark(port: int, upload_dir: str, size_mb: int, chunk_sizes_kib: list[int]):
    total_bytes = size_mb * 1024 * 1024
    results = []
    for chunk_kib in chunk_sizes_kib:
        up_mbps, down_mbps, ok = await _bench_chunk_size(port, upload_dir, total_bytes, chunk_kib)
        results.append((chunk_kib, up_mbps, down_mbps, ok))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark NearWire encrypted WebSocket throughput (AES-GCM-256)")
    parser.add_argument("--size-mb", type=int, default=32, help="Payload size in MiB (default: 32)")
    parser.add_argument(
        "--chunks",
        type=str,
        default="64,256,1024",
        help="Comma-separated chunk sizes in KiB (default: 64,256,1024)",
    )
    args = parser.parse_args()
    chunk_sizes_kib = [int(c.strip()) for c in args.chunks.split(",") if c.strip()]

    with tempfile.TemporaryDirectory(prefix="nearwire_bench_") as upload_dir:
        application = create_app(upload_dir=upload_dir)
        port = _find_free_port()
        config = uvicorn.Config(application, host="127.0.0.1", port=port, log_level="warning")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        try:
            _wait_for_server(port)
            results = asyncio.run(_run_benchmark(port, upload_dir, args.size_mb, chunk_sizes_kib))
        finally:
            server.should_exit = True
            thread.join(timeout=5.0)

    print(f"\nNearWire Phase 2 Encrypted (AES-GCM-256) Loopback Benchmark ({args.size_mb} MiB payload)\n")
    print("| Chunk Size | Upload (MB/s) | Download (MB/s) | Integrity |")
    print("|------------|---------------|-----------------|-----------|")
    all_ok = True
    for chunk_kib, up_mbps, down_mbps, ok in results:
        status = "OK" if ok else "FAIL"
        all_ok = all_ok and ok
        print(f"| {chunk_kib} KiB | {up_mbps:.1f} | {down_mbps:.1f} | {status} |")
    print()
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
