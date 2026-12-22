# NearWire

Account-free, cloud-free LAN file transfer between a desktop and a phone.

The desktop runs a lightweight Python daemon (`nearwire`). The phone uses only its browser: scan a terminal QR code, confirm a short authentication code (coming in Phase 2), and transfer files directly over your local network.

## Engineering Constraints

1. **Zero cloud.** Data never leaves the LAN — no external signaling, relays, or databases.
2. **Zero install on mobile.** Standard browser client served directly by the daemon.
3. **Encrypted and authenticated by default (Phase 2).** Shared Wi-Fi is treated as hostile.
4. **Flat daemon memory (Phase 3 target).** Multi-GB transfers stream in chunks and stay under 100 MB daemon RSS (verified by test).
5. **Honest limits.** Known tradeoffs that the design cannot guarantee are documented below.

## Architecture

```text
            LOCAL SUBNET (RFC 1918 only)

  Desktop daemon                          Phone browser
  Python 3.11+ / FastAPI / Uvicorn        Plain JS, no build step
        |                                        |
        | 1. Show QR: http://IP:PORT/#s=..&k=..  |  (fragment added in Phase 2)
        |--------------------------------------->| (scan)
        | 2. GET / (static client)               |
        |<---------------------------------------|
        | 3. WS /ws/transfer                     |
        |<======================================>|
        |    Phase 2: X25519 + HKDF + 6-digit SAS
        |    Chunked 64 KiB binary frames
```

## Design Choices & Tradeoffs

| Component | Choice | Why |
|---|---|---|
| **Server** | FastAPI + Uvicorn | Async WebSocket streaming with backpressure and static client serving from one process. |
| **Client** | Plain HTML + Vanilla JS | Zero install on mobile and no frontend build pipeline or external CDN dependencies. |
| **Transport** | Chunked binary WebSockets | No NAT traversal is needed on a LAN; avoids WebRTC/aiortc SCTP CPU overhead and complexity. |
| **Crypto (Phase 2)** | Python `cryptography` + vendored `@noble/*` JS | `crypto.subtle` is blocked on plain `http://192.168.x.x` (non-secure context). Vendored pure-JS crypto works offline. |
| **Pairing (Phase 2)** | URL fragment (`#...`) + local 6-digit SAS | URL fragments never reach server HTTP requests/logs; locally derived SAS stops MitM key substitution. |
| **Network binding** | RFC 1918 private IPv4 only | Explicitly refuses `0.0.0.0` and public addresses to avoid unintended exposure. |

## Quickstart

Requires Python 3.11+.

```bash
# Install package and dev dependencies
pip install -e ".[dev]"

# Start the daemon on your auto-detected RFC 1918 LAN IP and print a QR code
nearwire start

# Optional: specify interface or port
nearwire start --host 192.168.1.50 --port 8000

# Run tests
pytest -v

# Run throughput benchmark
python bench/bench_throughput.py --size-mb 32
```

Health check endpoint: `GET /api/v1/health` returns `{"status": "ok", "version": "0.1.0"}`.

## Benchmarks

### Phase 1 Baseline — Unencrypted Loopback (`127.0.0.1`)

Measured via `python bench/bench_throughput.py --size-mb 32` (32 MiB random payload, disk I/O + incremental SHA-256 verification on download). This baseline will be compared against AES-GCM-256 encrypted frames in Phase 2.

| Chunk Size | Upload (MB/s) | Download (MB/s) | Integrity |
|------------|---------------|-----------------|-----------|
| 64 KiB | 22.8 | 22.8 | OK |
| 256 KiB | 21.8 | 23.4 | OK |
| 1024 KiB | 21.8 | 22.7 | OK |

## Known Limitations

1. **Page integrity over HTTP.** Serving client JavaScript over plain HTTP allows an active on-path Wi-Fi attacker to modify the page JS and defeat application-layer encryption. The QR code authenticates the *key*, not the *served code*. Optional `--tls` mode (Phase 4) reduces this risk.
2. **AP/client isolation.** Many campus and public Wi-Fi networks block device-to-device traffic. Use a desktop or phone hotspot as a workaround.
3. **Mobile browser receive limits.** Phone-to-desktop uploads stream via `File.slice()`, but desktop-to-phone downloads in a browser must assemble a `Blob` in memory (especially tight on mobile Safari). The <100 MB RAM guarantee applies strictly to the desktop daemon.
4. **Metadata visibility.** File names and sizes are visible to the host and on the wire until control-frame encryption is added.

## Roadmap

- [x] **Phase 1: Working core, unencrypted** — `nearwire` package, RFC 1918 binding, terminal QR code (`segno`), static zero-install client, chunked WebSocket upload/download, baseline throughput benchmark.
- [ ] **Phase 2: Crypto and pairing** — X25519 + HKDF-SHA256 + AES-GCM-256 with AAD, vendored `@noble/*` JS, URL-fragment QR pairing, local 6-digit SAS approval, shared Python/JS test vectors, tamper/replay/truncation fail-closed tests.
- [ ] **Phase 3: Streaming hardening** — `.part` files, incremental whole-file SHA-256, final-chunk flag, strict sanitization/caps, per-IP rate limiting, `Host` header validation, 2 GB transfer under 100 MB daemon RSS proof.
- [ ] **Phase 4: Extras** — Progress/speed UI, resume/retry, clipboard sync, mDNS discovery, `--tls` mode, optional `aiortc` WebRTC benchmark comparison, `docs/THREAT_MODEL.md`.
