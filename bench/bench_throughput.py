"""Baseline WebSocket throughput benchmark for NearWire (Phase 1, unencrypted).

Usage:
    python bench/bench_throughput.py --size-mb 32 --chunks 64,256,1024
"""

import argparse
import asyncio
import hashlib
import json
import os
import socket
import threading
import time
import urllib.request

import uvicorn
import websockets

from nearwire.server import app as app_module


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


async def _bench_chunk_size(port: int, total_bytes: int, chunk_kib: int) -> tuple[float, float, bool]:
    chunk_bytes = chunk_kib * 1024
    filename = f"bench_{chunk_kib}k.bin"
    payload = os.urandom(total_bytes)
    expected_sha256 = hashlib.sha256(payload).hexdigest()
    uri = f"ws://127.0.0.1:{port}/ws/transfer"
    saved_path = os.path.join(app_module.UPLOAD_DIR, filename)

    try:
        async with websockets.connect(uri, max_size=None) as ws:
            # --- Upload ---
            t0 = time.perf_counter()
            await ws.send(json.dumps({"action": "upload_start", "filename": filename, "size": total_bytes}))
            ready = json.loads(await ws.recv())
            if ready.get("status") != "upload_ready":
                raise RuntimeError(f"Unexpected upload_ready response: {ready}")

            for offset in range(0, total_bytes, chunk_bytes):
                await ws.send(payload[offset:offset + chunk_bytes])

            await ws.send(json.dumps({"action": "upload_end", "filename": filename}))
            done = json.loads(await ws.recv())
            if done.get("status") != "upload_complete":
                raise RuntimeError(f"Unexpected upload_complete response: {done}")
            upload_elapsed = time.perf_counter() - t0
            upload_mbps = (total_bytes / (1024 * 1024)) / upload_elapsed

            # --- Download ---
            hasher = hashlib.sha256()
            t1 = time.perf_counter()
            await ws.send(json.dumps({"action": "download_request", "filename": filename}))
            start_msg = json.loads(await ws.recv())
            if start_msg.get("status") != "download_start":
                raise RuntimeError(f"Unexpected download_start response: {start_msg}")

            received_bytes = 0
            while True:
                msg = await ws.recv()
                if isinstance(msg, str):
                    ctrl = json.loads(msg)
                    if ctrl.get("status") == "download_end":
                        break
                    raise RuntimeError(f"Unexpected download control message: {ctrl}")
                hasher.update(msg)
                received_bytes += len(msg)

            download_elapsed = time.perf_counter() - t1
            download_mbps = (received_bytes / (1024 * 1024)) / download_elapsed
            integrity_ok = (received_bytes == total_bytes) and (hasher.hexdigest() == expected_sha256)
            return upload_mbps, download_mbps, integrity_ok
    finally:
        if os.path.exists(saved_path):
            os.remove(saved_path)


async def _run_benchmark(port: int, size_mb: int, chunk_sizes_kib: list[int]) -> list[tuple[int, float, float, bool]]:
    total_bytes = size_mb * 1024 * 1024
    results = []
    for chunk_kib in chunk_sizes_kib:
        up_mbps, down_mbps, ok = await _bench_chunk_size(port, total_bytes, chunk_kib)
        results.append((chunk_kib, up_mbps, down_mbps, ok))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark NearWire WebSocket throughput (unencrypted)")
    parser.add_argument("--size-mb", type=int, default=32, help="Payload size in MiB (default: 32)")
    parser.add_argument(
        "--chunks",
        type=str,
        default="64,256,1024",
        help="Comma-separated chunk sizes in KiB (default: 64,256,1024)",
    )
    args = parser.parse_args()
    chunk_sizes_kib = [int(c.strip()) for c in args.chunks.split(",") if c.strip()]

    port = _find_free_port()
    config = uvicorn.Config(app_module.app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    try:
        _wait_for_server(port)
        results = asyncio.run(_run_benchmark(port, args.size_mb, chunk_sizes_kib))
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)

    print(f"\nNearWire Phase 1 Unencrypted Loopback Benchmark ({args.size_mb} MiB payload)\n")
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
