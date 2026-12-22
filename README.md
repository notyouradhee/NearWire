# NearWire

Account-free, cloud-free LAN file transfer between a desktop and a phone.

The desktop runs a lightweight Python daemon (`nearwire`). The phone uses only its browser: scan a terminal QR code, confirm a 6-digit Short Authentication String (SAS), and transfer files over an end-to-end encrypted WebSocket directly on your local network.

## Engineering Constraints

1. **Zero cloud.** Data never leaves the LAN — no external signaling, relays, or databases.
2. **Zero install on mobile.** Standard browser client served directly by the daemon (offline vendored `@noble/*` ESM bundle, zero CDNs).
3. **Encrypted and authenticated by default.** Shared Wi-Fi is treated as hostile: X25519 + HKDF-SHA256 + 6-digit local SAS + AES-GCM-256 frames (both data and post-handshake control messages).
4. **Flat daemon memory (verified).** A 2 GiB encrypted transfer peaks at **59.69 MB** daemon RSS (under the 100 MB target; only +4.75 MB over a 16 MiB transfer).
5. **Honest limits.** Known tradeoffs that the design cannot guarantee are documented below.

## Architecture

```text
            LOCAL SUBNET (RFC 1918 only)

  Desktop daemon                          Phone browser
  Python 3.11+ / FastAPI / Uvicorn        Plain JS + vendored @noble/* (50 KB)
        |                                        |
        | 1. QR: http://IP:PORT/#sid=..&s=..&k=..|
        |--------------------------------------->| (scan; fragment never hits HTTP logs)
        | 2. GET / (static client)               |
        |<---------------------------------------|
        | 3. WS /ws/{session_id} handshake       |
        |<-------------------------------------->|
        |    X25519 + HMAC proof + HKDF-SHA256   |
        |    6-digit SAS computed locally        |
        | 4. Compare SAS, approve in terminal    |
        | 5. AES-GCM-256 binary frames (data +   |
        |    control messages with 14-byte AAD)  |
        |    .part atomic write + SHA-256 verify |
        |<======================================>|
```

## Design Choices & Tradeoffs

| Component | Choice | Why |
|---|---|---|
| **Server** | FastAPI + Uvicorn | Async WebSocket streaming with backpressure, loopback-only control API, and static client serving from one process. |
| **Client** | Plain HTML + Vanilla JS | Zero install on mobile and no frontend build pipeline or external CDN dependencies. |
| **Transport** | Chunked binary WebSockets | No NAT traversal is needed on a LAN; avoids WebRTC/aiortc SCTP CPU overhead and complexity. |
| **Crypto** | Python `cryptography` + vendored `@noble/*` JS | `crypto.subtle` is blocked on plain `http://192.168.x.x` (non-secure context). Vendored pure-JS crypto works offline and matches Python byte-for-byte via shared test vectors. |
| **Pairing** | URL fragment (`#...`) + local 6-digit SAS | URL fragments never reach server HTTP requests/logs; secret `s` proves QR possession and locally derived SAS stops MitM key substitution. |
| **Control encryption** | AES-GCM-256 (`frame_type = 0x02`) | Wraps `FILE_MANIFEST`, `FILE_ACCEPT`, `LIST_FILES`, `DOWNLOAD_REQUEST`, and `TRANSFER_DONE` to hide filenames and sizes on the LAN after pairing. |
| **Integrity & writes** | `.part` + single-pass SHA-256 + auto-rename | Streams straight to a unique `.part` file, verifies whole-file SHA-256 on `TRANSFER_DONE`, deletes `.part` on any error, and auto-renames collisions (`slides (1).pdf`). |
| **Network hardening** | RFC 1918 binding + `Host` guard + rate limit | Refuses `0.0.0.0`, blocks DNS-rebinding `Host` headers on HTTP and WebSocket, enforces manifest/size caps, and rate-limits failed handshakes per source IP. |

## Quickstart

Requires Python 3.11+ (Node.js is only needed to run the Python↔JS crypto interop test suite).

```bash
# Install package and dev dependencies
pip install -e ".[dev]"

# Start the daemon on your auto-detected RFC 1918 LAN IP and print a QR code
# Received files default to ./nearwire_received (auto-created)
nearwire start

# Optional flags: custom destination, interface, port, caps, mobile warning threshold
nearwire start --host 192.168.1.50 --port 8000 --dest ./drops --max-file-gb 10 --mobile-warn-mb 500

# When a phone scans the QR code, compare the 6-digit SAS printed in the
# terminal with the phone screen, then enter `y` to approve.

# Run fast test suite (Python + JS crypto interop + security hardening + 16 MiB RSS)
pytest -v -m "not slow"

# Run full flat-memory RSS proof including the 2 GiB encrypted transfer
pytest tests/test_rss_streaming.py -v -s

# Run encrypted loopback throughput benchmark
python bench/bench_throughput.py --size-mb 32
```

Health check endpoint: `GET /api/v1/health` returns `{"status": "ok", "version": "0.1.0"}`.
Host session endpoints (`POST /api/v1/sessions`, `GET /api/v1/sessions/{id}`, `POST /api/v1/sessions/{id}/approve`, `POST /api/v1/sessions/{id}/reject`) are restricted to loopback (`127.0.0.1` / `::1`).

## Benchmarks

### Loopback Comparison (`127.0.0.1`, 32 MiB random payload)

Measured with `python bench/bench_throughput.py --size-mb 32` (disk I/O + incremental SHA-256 verification on both upload and download).

| Chunk Size | Unencrypted Up (MB/s) | Unencrypted Down (MB/s) | AES-GCM-256 + SHA-256 Up (MB/s) | AES-GCM-256 + SHA-256 Down (MB/s) | Integrity |
|------------|-----------------------|-------------------------|---------------------------------|-----------------------------------|-----------|
| 64 KiB | 22.8 | 22.8 | 21.4 | 20.1 | OK |
| 256 KiB | 21.8 | 23.4 | 21.7 | 22.0 | OK |
| 1024 KiB | 21.8 | 22.7 | 20.8 | 19.1 | OK |

### Flat-Memory Proof (Isolated Daemon Subprocess)

Measured with `pytest tests/test_rss_streaming.py -v -s` (encrypted AES-GCM-256 WebSocket upload into `.part` file, single-pass SHA-256 verification, atomic rename, zero `.part` leftovers).

| Transfer Size | Chunk Layout | Daemon Current RSS | Daemon Peak RSS | Limit | Result |
|---------------|--------------|--------------------|-----------------|-------|--------|
| 16 MiB | 64 × 256 KiB | 53.61 MB | 54.94 MB | < 100 MB | PASS |
| **2 GiB** | **2,048 × 1 MiB** | **53.34 MB** | **59.69 MB** | **< 100 MB** | **PASS** |

A 128× increase in transfer size (16 MiB → 2 GiB) increased peak daemon RSS by only **4.75 MB**.

## Known Limitations

1. **Page integrity over HTTP.** Serving client JavaScript over plain HTTP allows an active on-path Wi-Fi attacker to modify the page JS and defeat application-layer encryption. The QR code authenticates the *key*, not the *served code*. Optional `--tls` mode (Phase 4) reduces this risk.
2. **AP/client isolation.** Many campus and public Wi-Fi networks block device-to-device traffic. Use a desktop or phone hotspot as a workaround.
3. **Mobile browser receive limits.** Phone-to-desktop uploads stream via `File.slice()`, but desktop-to-phone downloads in a browser must assemble a `Blob` in memory (especially tight on mobile Safari). The browser displays a warning above the configurable threshold (default `500 MiB`). The <100 MB RAM guarantee applies strictly to the desktop daemon.
4. **Pre-handshake metadata.** Post-handshake control messages (filenames, sizes, manifests) are encrypted in AES-GCM frames, but the IP/port, WebSocket upgrade, and session ID path remain visible on plain HTTP/WS.

## Roadmap

- [x] **Phase 1: Working core, unencrypted** — `nearwire` package, RFC 1918 binding, terminal QR code (`segno`), static zero-install client, chunked WebSocket upload/download, baseline throughput benchmark.
- [x] **Phase 2: Crypto and pairing** — X25519 + HKDF-SHA256 + AES-GCM-256 with 14-byte AAD, encrypted post-handshake control frames, 50 KB vendored `@noble/*` JS bundle, URL-fragment QR pairing, local 6-digit SAS approval (terminal prompt + loopback-only API), Python↔JS test vectors, tamper/replay/truncation fail-closed tests.
- [x] **Phase 3: Streaming hardening** — `.part` atomic writes, collision auto-rename (`stem (N).ext`), single-pass streaming SHA-256 (Python & browser JS), `./nearwire_received` + `--dest`, manifest/size caps, per-IP handshake rate limiting, pure ASGI `Host` header guard, 500 MiB mobile receive warning, **2 GiB encrypted transfer at 59.69 MB peak daemon RSS**.
- [ ] **Phase 4: Extras** — Resume/retry, clipboard sync, mDNS discovery, `--tls` mode, optional `aiortc` WebRTC benchmark comparison, `docs/THREAT_MODEL.md`.
