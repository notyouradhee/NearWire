# Nearwire: Technical Specification v2 (formerly DropWire)

Revised after architecture review. Paste this into a fresh chat to start implementation.

## 1. Summary

**Nearwire** is an account-free, cloud-free tool for moving files and text between a desktop and a phone on the same local network. The desktop runs a small Python daemon. The phone uses only its browser: scan a QR code, confirm a short code, transfer.

**Domain:** systems programming, local networking, applied cryptography.

### Engineering constraints

1. **Zero cloud.** Data never leaves the LAN. No external signaling, relays or databases.
2. **Zero install on mobile.** The phone uses a standard browser only.
3. **Encrypted and authenticated by default.** Shared Wi-Fi is treated as hostile.
4. **Flat memory on the desktop.** A 10 GB transfer must use under 100 MB RAM in the daemon (verified by a test).
5. **Honest limits.** Anything the design cannot guarantee is documented in the README (see section 9).

### Non-goals

- Working on networks with AP/client isolation (documented workaround: use a hotspot).
- Multi-GB receives on mobile Safari (see section 7).
- Defending against an attacker who can modify traffic *and* the page JavaScript (see section 9).

---

## 2. Key changes from v1

| v1 | v2 | Why |
|---|---|---|
| WebRTC primary, WebSocket fallback | **Encrypted chunked WebSocket primary, WebRTC optional experiment** | No NAT on a LAN, so WebRTC's main benefit is unused; aiortc's Python SCTP is CPU-bound |
| Web Crypto (`crypto.subtle`) | **Pure-JS crypto (`@noble/*`)** | `crypto.subtle` requires a secure context; `http://192.168.x.x` is not one |
| `sas_code` sent in SDP message | **SAS computed locally, never transmitted** | A transmitted SAS can be echoed by an attacker |
| 4-digit SAS | **6-digit SAS from a transcript hash** | 1-in-10,000 is too weak |
| AES-GCM over DTLS plus per-chunk SHA-256 | **App-layer AES-GCM only; whole-file SHA-256** | GCM already authenticates each chunk |
| mDNS in Phase 1 | **mDNS is an extra (Phase 4)** | Phones do not use it; the QR carries the address |
| Docker host networking as main distribution | **`pipx` / PyInstaller; Docker for Linux only** | `network_mode: host` does not expose the LAN on Windows/macOS |
| "<100 MB RAM" everywhere | **Guarantee scoped to the desktop daemon** | Mobile browsers buffer received files |

---

## 3. Architecture

```
            LOCAL SUBNET (RFC 1918 only)

  Desktop daemon                          Phone browser
  Python 3.11+ / FastAPI / Uvicorn        Plain JS, no build step
        |                                        |
        | 1. Show QR: http://IP:PORT/#s=..&k=..  |
        |---------------------------------------►| (scan)
        | 2. GET / (static client)               |
        |◄---------------------------------------|
        | 3. WS /ws/{session_id}  handshake      |
        |◄--------------------------------------►|
        |    X25519 + HKDF, SAS shown on both    |
        | 4. Humans compare SAS, host approves   |
        | 5. Encrypted binary frames over WS     |
        |◄======================================►|
```

Putting the key and secret in the **URL fragment** (`#s=...&k=...`) means they are never sent to the server in an HTTP request and do not appear in server logs.

### Components

- **Discovery:** QR code carries IP, port, session token, host public key. mDNS (`_nearwire._tcp.local.`) is an optional desktop-to-desktop extra.
- **Server:** FastAPI + Uvicorn. `GET /` serves the static client, `GET /api/v1/health` for diagnostics, `WS /ws/{session_id}` for handshake and transfer.
- **Transport (primary):** WebSocket binary frames, chunked, encrypted at application level.
- **Transport (experimental):** WebRTC DataChannel via `aiortc`, benchmarked against WebSocket. Only added after the core works.
- **Optional TLS mode:** `nearwire start --tls` serves HTTPS with a self-signed certificate. This unlocks `crypto.subtle` and service workers, at the cost of a browser warning.

---

## 4. Pairing and cryptography

### Handshake

1. Host generates an ephemeral X25519 keypair, a 128-bit random secret `s`, and a session ID.
2. QR encodes `http://<ip>:<port>/#sid=<id>&s=<s>&k=<host_pub>`.
3. Phone scans and loads the client. It generates its own ephemeral X25519 keypair.
4. Phone opens the WebSocket and sends `CLIENT_HELLO` with its public key and a proof that it holds `s` (HMAC over the public key).
5. Both sides compute `shared = X25519(priv, peer_pub)`.
6. Both derive keys with HKDF-SHA256 using `salt = s` and `info = transcript_hash`:
   - `k_c2h`: client-to-host key
   - `k_h2c`: host-to-client key
   - `sas_key`: used only for the SAS
7. **SAS:** 6 digits derived from `sas_key` over `transcript_hash = SHA-256(host_pub || client_pub || session_id)`. **Each side computes it locally. It is never sent.**
8. User compares the two screens; host user clicks **Approve**. Only then does the session move to `AUTHENTICATED`.

### Why two factors

- The secret `s` in the QR means only someone who saw the QR can complete the handshake.
- The SAS confirms the right physical device connected, and catches a key substitution.
- A 5-second handshake timeout and one-use session tokens limit scanners.

### Frame encryption (AES-GCM-256)

- Separate key per direction, so nonces never collide across directions.
- **Nonce (12 bytes):** `4-byte stream prefix || 8-byte counter`. The counter only increments; never reuse a nonce under a key.
- **AAD:** `session_id || file_id || chunk_index || final_flag`. This binds each chunk to its position and detects reordering, replay and truncation.
- A `final_flag` on the last chunk lets the receiver detect early truncation.
- **Integrity:** whole-file SHA-256 declared in the manifest, computed incrementally on the receiver and compared at the end. No per-chunk hash is needed.

### Libraries

- Python: `cryptography` (X25519, HKDF, AESGCM).
- Browser: `@noble/curves` (x25519), `@noble/hashes` (hkdf, sha256, hmac), `@noble/ciphers` (aes-gcm). Vendor the files locally (no CDN) so the client works fully offline.
- Write test vectors in Python and verify the JS implementation produces identical output.

---

## 5. Protocol

**Control messages** are JSON text frames. **Data** is binary frames. SAS is never in any message.

```json
{ "type": "CLIENT_HELLO", "session_id": "...", "device_name": "iPhone 15 Pro",
  "client_public_key": "<b64>", "proof": "<b64 HMAC>" }

{ "type": "SERVER_HELLO", "host_public_key": "<b64>", "protocol_version": 1 }

{ "type": "SAS_CONFIRMED" }

{ "type": "FILE_MANIFEST", "files": [
  { "file_id": 1, "name": "slides.pdf", "size_bytes": 14680064,
    "mime_type": "application/pdf", "chunk_size": 65536,
    "total_chunks": 224, "sha256": "<hex>" } ] }

{ "type": "FILE_ACCEPT", "file_id": 1 }
{ "type": "TRANSFER_DONE", "file_id": 1 }
{ "type": "ERROR", "code": "HASH_MISMATCH", "message": "..." }
```

**Data frame (binary):**

```
[1 byte frame_type][4 bytes file_id][8 bytes chunk_index][1 byte flags][ciphertext][16 byte GCM tag]
```

The header (everything before the ciphertext) is included in the AAD. The nonce is derived from the counter and is not transmitted if both sides track it. If you allow retransmit or resume later, send the counter explicitly.

---

## 6. Flow control and memory

- **Chunk size:** 64 KiB to start. Benchmark 64, 256 and 1024 KiB.
- **Browser sender:** read with `File.slice()` one chunk at a time. Before each send, wait while `ws.bufferedAmount > HIGH_WATER` (e.g. 8 MB). WebSockets have no "buffered amount low" event, so poll with a short timer.
- **Daemon sender:** read from disk in chunks, `await websocket.send_bytes(...)`, which applies backpressure.
- **Daemon receiver:** write each decrypted chunk to a `.part` file, update the running hash, rename on success. Never hold the whole file in memory.
- **Test:** transfer a 2 GB sparse file and assert peak RSS stays under 100 MB.

---

## 7. Mobile receive limits

Receiving large files in a mobile browser is the hardest part of the browser-only constraint.

- **Phone to desktop:** fine. Streams from `File.slice()`, flat memory.
- **Desktop to phone:** the browser must assemble received chunks into a `Blob`, which can sit in memory. Mobile Safari is the tightest. Streaming straight to disk needs a service worker (secure context) or APIs not available on iOS.
- **Decision:** set a configurable mobile receive warning (start with ~500 MB, then **measure on your own devices** and adjust). Above it, show a warning. With `--tls`, try the service-worker streaming download as a stretch goal.
- Document this in the README. Do not claim the RAM guarantee for phones.

---

## 8. Security hardening

- Bind only to a chosen RFC 1918 interface address (or loopback), not `0.0.0.0`.
- Validate the `Host` header against the bound addresses (blocks DNS-rebinding style requests).
- One-time session tokens, expiry (e.g. 5 minutes if unused), and a 5-second post-connect handshake deadline.
- Rate-limit failed handshakes per source IP.
- Sanitize incoming filenames (strip paths, reject `..`, control characters; confine writes to the download directory).
- Cap manifest size, file count and declared `size_bytes` before accepting anything.
- Never log secrets, keys or the SAS.

---

## 9. Known limitations (put these in the README)

1. **Page integrity.** The client JavaScript is served over HTTP. An attacker who can actively modify traffic on your Wi-Fi can alter it and defeat the cryptography. The QR code authenticates the *key*, not the *code*. `--tls` with a trusted or pinned certificate reduces this. Say so openly.
2. **Client isolation.** Many campus/public networks block all device-to-device traffic. Use the host PC's hotspot or a phone hotspot.
3. **Mobile receive size** is bounded by the browser (section 7).
4. **Metadata** such as file names and sizes is visible to the host, and to the network if you skip encryption of control messages. Decide whether to encrypt control frames after the handshake (recommended).

---

## 10. Data models (Pydantic)

```python
from datetime import datetime, timezone
from typing import Literal, Optional
from pydantic import BaseModel, Field
import uuid

def now() -> datetime:
    return datetime.now(timezone.utc)   # utcnow() is deprecated in 3.12

class FileMetadata(BaseModel):
    file_id: int
    filename: str
    size_bytes: int
    mime_type: str = "application/octet-stream"
    sha256_hash: str
    chunk_size: int = 65536
    total_chunks: int

class TransferSession(BaseModel):
    session_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    status: Literal["IDLE", "PAIRING", "AWAITING_SAS", "AUTHENTICATED",
                    "TRANSFERRING", "COMPLETED", "FAILED"] = "IDLE"
    client_device_name: Optional[str] = None
    files: list[FileMetadata] = []
    bytes_transferred: int = 0
    total_bytes: int = 0
    created_at: datetime = Field(default_factory=now)
```

Keep secrets (`s`, private keys, derived keys) out of the model and out of any serialization. Hold them in a separate in-memory object.

---

## 11. Repository structure

```
nearwire/
├── README.md              # Threat model, limitations, benchmarks, quickstart
├── pyproject.toml
├── nearwire/
│   ├── cli.py             # `nearwire start [--tls] [--iface]`
│   ├── core/
│   │   ├── crypto.py      # X25519, HKDF, SAS, AES-GCM framing
│   │   ├── framing.py     # Binary frame encode/decode
│   │   ├── transfer.py    # Chunking, backpressure, hashing, .part files
│   │   ├── netinfo.py     # Interface detection, RFC 1918 filtering
│   │   ├── state.py       # Session registry and state machine
│   │   └── mdns.py        # (Phase 4) zeroconf
│   ├── server/
│   │   ├── app.py
│   │   ├── routes_api.py
│   │   └── routes_ws.py
│   └── client_web/
│       ├── index.html
│       ├── css/style.css
│       └── js/
│           ├── app.js
│           ├── crypto.js       # noble-based, matches crypto.py
│           ├── transfer.js     # chunking and bufferedAmount control
│           └── vendor/         # vendored noble libs
├── tests/
│   ├── test_crypto.py          # vectors, nonce uniqueness, tamper tests
│   ├── test_framing.py
│   ├── test_state.py
│   └── test_transfer.py        # flat-memory and hash tests
├── bench/
│   └── bench_throughput.py     # WebSocket vs (later) WebRTC
└── docs/
    └── THREAT_MODEL.md
```

---

## 12. Roadmap (each phase has an exit criterion)

**Phase 1: Working core, unencrypted (about 5 to 7 days)**
- Scaffold the repo, CLI, interface detection and RFC 1918 binding.
- FastAPI serves the client; QR code in the terminal (`segno` or `qrcode`).
- Browser uploads a file to the daemon and downloads one from it over a plain WebSocket.
- **Exit:** phone-to-PC and PC-to-phone transfer works; you have a first throughput number (MB/s).

**Phase 2: Crypto and pairing (about 7 to 10 days)**
- `crypto.py` and `crypto.js` with shared test vectors.
- Handshake, SAS UI on both sides, host approval, binary frame encryption with AAD.
- **Exit:** Python and JS interoperate; tamper, replay and truncation tests all fail closed.

**Phase 3: Streaming hardening (about 7 days)**
- Backpressure, `.part` files, incremental hash, final-chunk flag, error handling.
- Filename sanitization, size caps, rate limits, Host-header validation.
- **Exit:** 2 GB transfer under 100 MB daemon RSS; hash verified.

**Phase 4: Extras (as time allows)**
- Resume/retry, clipboard text sync, progress and speed UI.
- mDNS for desktop discovery, `--tls` mode, PyInstaller or `pipx` packaging.
- `aiortc` DataChannel experiment and the benchmark comparison.
- **Exit:** README contains a results table and a written conclusion.

---

## 13. Portfolio notes

Similar tools exist (PairDrop, LocalSend, croc). In the README, state what Nearwire adds: a documented threat model, interoperable Python/JS crypto with test vectors, and measured benchmarks. Include a threat-model table and the limitations in section 9. For security-focused roles, honest tradeoffs matter more than feature count.

---

## 14. Kickoff prompt for the next chat

> I'm building Nearwire, a LAN file-transfer tool: Python daemon (FastAPI, WebSockets) plus a zero-install browser client. Please read the attached spec v2. We're starting **Phase 1**: scaffold the repository, then implement `nearwire/cli.py`, `nearwire/core/netinfo.py` (detect private IPv4 interfaces, bind only to RFC 1918 addresses), the FastAPI app that serves the static client, and a terminal QR code. Then add plain WebSocket upload/download of a single file and a script that measures throughput. Give complete, modular code with short explanations and tests where sensible. Don't add encryption yet.
