# NearWire

Account-free, cloud-free, end-to-end encrypted LAN file and clipboard transfer between a desktop and a phone.

The desktop runs a lightweight Python daemon (`nearwire`). The phone uses only its browser: scan a terminal QR code, confirm a 6-digit Short Authentication String (SAS), and transfer files or notes directly over your local network.

> See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full STRIDE threat table, cryptographic key schedule, and honest limitations.

## Why NearWire?

Similar tools already exist (**PairDrop**, **LocalSend**, **croc**). NearWire does not try to out-feature them — it is built to demonstrate **documented security engineering**, **cross-language cryptographic interoperability**, and **measured systems guarantees**:

| Tool | Mobile Install | Cloud/Relay Needed | Documented Threat Model | Verified Python↔JS Test Vectors | Flat Daemon RSS Proof |
|---|---|---|---|---|---|
| **PairDrop** | None (browser) | Signaling server (or self-host) | Minimal | N/A | Not specified |
| **LocalSend** | App required | No (LAN) | Basic | Single runtime | Not specified |
| **croc** | CLI / app required | Public relay by default (LAN option) | Good (PAKE) | Single runtime | Not specified |
| **NearWire** | **None (browser)** | **No (strictly LAN)** | **Full STRIDE + honest limits** | **Byte-identical Python↔Node suite** | **2 GiB @ 59.69 MB peak RSS** |

## Engineering Constraints

1. **Zero cloud.** Data never leaves the LAN — no external signaling, relays, or databases.
2. **Zero install on mobile.** Standard browser client served directly by the daemon (50 KB offline vendored `@noble/*` ESM bundle, zero CDNs).
3. **Encrypted and authenticated by default.** Shared Wi-Fi is treated as hostile: X25519 + HKDF-SHA256 + local 6-digit SAS + AES-GCM-256 frames (data, post-handshake control messages, and clipboard notes).
4. **Flat daemon memory (verified).** A 2 GiB encrypted transfer peaks at **59.69 MB** daemon RSS (under the 100 MB target; only +4.75 MB over a 16 MiB transfer).
5. **Honest limits.** Known tradeoffs that the design cannot guarantee are documented below and in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Architecture

```text
            LOCAL SUBNET (RFC 1918 only)

  Desktop daemon                          Phone browser
  Python 3.11+ / FastAPI / Uvicorn        Plain JS + vendored @noble/* (50 KB)
        |                                        |
        | 1. QR: http(s)://IP:PORT/#sid=..&s=..&k=..
        |--------------------------------------->| (scan; fragment never hits HTTP logs)
        | 2. GET / (static client)               |
        |<---------------------------------------|
        | 3. WS(S) /ws/{session_id} handshake    |
        |<-------------------------------------->|
        |    X25519 + HMAC proof + HKDF-SHA256   |
        |    6-digit SAS computed locally        |
        | 4. Compare SAS, approve in terminal    |
        | 5. AES-GCM-256 binary frames (data,    |
        |    control metadata & clipboard notes) |
        |    .part atomic write + SHA-256 verify |
        |<======================================>|
```

## Design Choices & Tradeoffs

| Component | Choice | Why |
|---|---|---|
| **Server** | FastAPI + Uvicorn | Async WebSocket streaming with backpressure, loopback-only control API, optional TLS, and static client serving from one process. |
| **Client** | Plain HTML + Vanilla JS | Zero install on mobile and no frontend build pipeline or external CDN dependencies. |
| **Transport** | Chunked binary WebSockets | No NAT traversal is needed on a LAN; avoids WebRTC/aiortc SCTP CPU overhead and native dependencies. |
| **Crypto** | Python `cryptography` + vendored `@noble/*` JS | `crypto.subtle` is blocked on plain `http://192.168.x.x` (non-secure context). Vendored pure-JS crypto works offline and matches Python byte-for-byte via shared test vectors. |
| **Pairing** | URL fragment (`#...`) + local 6-digit SAS | URL fragments never reach server HTTP requests/logs; secret `s` proves QR possession and locally derived SAS stops MitM key substitution. |
| **Control & notes** | AES-GCM-256 (`frame_type = 0x02`) | Encrypts `FILE_MANIFEST`, `FILE_ACCEPT`, `LIST_FILES`, `DOWNLOAD_REQUEST`, `TRANSFER_DONE`, and `TEXT_MESSAGE` (clipboard sync) after pairing. |
| **Integrity & writes** | `.part` + single-pass SHA-256 + auto-rename | Streams straight to a unique `.part` file, verifies whole-file SHA-256 on `TRANSFER_DONE`, deletes `.part` on any error, and auto-renames collisions (`slides (1).pdf`). |
| **Network hardening** | RFC 1918 binding + `Host` guard + rate limit | Refuses `0.0.0.0`, blocks DNS-rebinding `Host` headers on HTTP and WebSocket, enforces manifest/size/text caps, and rate-limits failed handshakes per source IP. |
| **Optional TLS** | `--tls` (ephemeral ECDSA P-256) | Serves HTTPS/WSS with zero extra dependencies and prints the SHA-256 certificate fingerprint in the terminal to mitigate active HTTP JS tampering. |

## Quickstart

Requires Python 3.11+ (Node.js is only needed to run the Python↔JS crypto interop test suite).

```bash
# Install package and dev dependencies
pip install -e ".[dev]"

# Start on auto-detected RFC 1918 LAN IP and print a QR code
# Received files default to ./nearwire_received (auto-created)
nearwire start

# Optional: HTTPS/WSS with ephemeral self-signed ECDSA cert + SHA-256 fingerprint
nearwire start --tls

# Optional: custom destination, interface, port, caps, mobile warning threshold
nearwire start --host 192.168.1.50 --port 8000 --dest ./drops --max-file-gb 10 --mobile-warn-mb 500
```

When a phone scans the QR code:
1. Compare the 6-digit SAS printed in the terminal with the phone screen, then enter `y` to approve.
2. Upload/download files with live MB/s speed, ETA, and single-pass SHA-256 verification.
3. Send URLs or notes bidirectionally via the **Encrypted Clipboard / Notes** panel (one-click Copy works on both HTTP and HTTPS).

### Running Tests & Benchmarks

```bash
# Fast test suite (crypto, framing, Python↔JS interop, security, TLS, text sync, 16 MiB RSS)
pytest -v -m "not slow"

# Full flat-memory RSS proof including the 2 GiB encrypted transfer
pytest tests/test_rss_streaming.py -v -s

# Encrypted loopback throughput benchmark
python bench/bench_throughput.py --size-mb 32
```

### Local Host API

Health check: `GET /api/v1/health` returns `{"status": "ok", "version": "0.1.0"}`.
All host session endpoints are restricted to loopback (`127.0.0.1` / `::1`; non-loopback clients receive `403`):
- `POST /api/v1/sessions` — create a pairing session
- `GET /api/v1/sessions/{id}` — inspect non-secret session metadata
- `POST /api/v1/sessions/{id}/approve` / `reject` — approve or reject the pending SAS
- `GET /api/v1/sessions/{id}/messages` — read received encrypted clipboard notes
- `POST /api/v1/sessions/{id}/text` — push an encrypted note (`{"text": "..."}`, max 64 KiB) to the paired phone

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

### Benchmark Conclusion

1. **Encryption overhead is minimal at 256 KiB chunks.** Adding full AES-GCM-256 authenticated framing, per-chunk AAD binding, encrypted control frames, and single-pass whole-file SHA-256 drops loopback throughput by only ~0.1–1.4 MB/s (`21.7 MB/s` up / `22.0 MB/s` down vs `21.8 / 23.4 MB/s` unencrypted). `256 KiB` is the sweet spot in our loopback runs, avoiding per-frame overhead at `64 KiB` and extra buffer churn at `1024 KiB`.
2. **Memory usage is genuinely flat.** Scaling transfer size **128×** from `16 MiB` to `2 GiB` raised peak daemon RSS by only **4.75 MB** (`54.94 MB` → `59.69 MB`), staying comfortably below the `100 MB` target.
3. **Chunked WebSockets fit LAN constraints well.** With no NAT to traverse, skipping WebRTC/ICE/SCTP keeps the entire daemon pure Python with zero heavy native media dependencies while saturating typical single-stream Wi-Fi transfer rates.

## Known Limitations

1. **Page integrity over plain HTTP.** Serving client JavaScript over plain HTTP allows an active on-path Wi-Fi attacker to modify the served JS and defeat application-layer encryption. The QR code authenticates the *key*, not the *served code*. Using `nearwire start --tls` and verifying the printed SHA-256 certificate fingerprint reduces this risk (at the cost of a one-time browser warning).
2. **AP/client isolation.** Many campus and public Wi-Fi networks block device-to-device traffic. Use a desktop or phone hotspot as a workaround.
3. **Mobile browser receive limits.** Phone-to-desktop uploads stream via `File.slice()`, but desktop-to-phone downloads in a browser must assemble a `Blob` in memory (especially tight on mobile Safari). The browser warns above `--mobile-warn-mb` (default `500 MiB`). The `< 100 MB` RAM guarantee applies strictly to the desktop daemon.
4. **Pre-handshake metadata.** Post-handshake control messages (filenames, sizes, manifests, and notes) are encrypted in AES-GCM frames, but the IP/port, WebSocket upgrade, and session ID path remain visible on plain HTTP/WS.

## Roadmap

- [x] **Phase 1: Working core, unencrypted** — `nearwire` package, RFC 1918 binding, terminal QR code (`segno`), static zero-install client, chunked WebSocket upload/download, baseline throughput benchmark.
- [x] **Phase 2: Crypto and pairing** — X25519 + HKDF-SHA256 + AES-GCM-256 with 14-byte AAD, encrypted post-handshake control frames, 50 KB vendored `@noble/*` JS bundle, URL-fragment QR pairing, local 6-digit SAS approval (terminal prompt + loopback-only API), Python↔JS test vectors, tamper/replay/truncation fail-closed tests.
- [x] **Phase 3: Streaming hardening** — `.part` atomic writes, collision auto-rename (`stem (N).ext`), single-pass streaming SHA-256 (Python & browser JS), `./nearwire_received` + `--dest`, manifest/size caps, per-IP handshake rate limiting, pure ASGI `Host` header guard, 500 MiB mobile receive warning, **2 GiB encrypted transfer at 59.69 MB peak daemon RSS**.
- [x] **Phase 4: Extras & portfolio polish** — Optional `--tls` mode (ephemeral ECDSA P-256 cert + SHA-256 fingerprint), bidirectional encrypted clipboard/notes sync, live MB/s & ETA progress UI, [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), tool comparison, and benchmark conclusion.
