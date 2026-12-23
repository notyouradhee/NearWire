# NearWire Threat Model

NearWire treats the local Wi-Fi network as **hostile by default**. This document defines what NearWire protects, who it defends against, concrete mitigations mapped to source code and tests, and known limitations that the design explicitly cannot solve.

## Assets

1. **Transferred file contents and metadata** (filenames, sizes, MIME types, clipboard notes).
2. **Ephemeral session secrets** (128-bit pairing secret `s`, X25519 private keys, derived AES-GCM-256 directional keys, and 6-digit SAS code).
3. **Desktop filesystem integrity** (preventing path traversal, overwrite of existing files, or disk exhaustion outside the configured `--dest` directory).
4. **Desktop host control surface** (session creation, SAS approval/rejection, text inbox, and outbound text injection).

## Trust Boundaries

| Boundary | Description |
|---|---|
| **Visual QR Channel (Trusted OOB)** | Desktop terminal renders `#sid=...&s=...&k=...` in a QR code scanned directly by the phone camera. |
| **Host Loopback (`127.0.0.1` / `::1`)** | Privileged host API (`/api/v1/sessions*`) and terminal `y/n` SAS prompt. |
| **LAN / Shared Wi-Fi (Untrusted)** | Carries HTTP/HTTPS static assets and WebSocket traffic; assumed observable and potentially tampered with. |
| **Browser Client (Semi-trusted / Integrity-sensitive)** | Executes vendored `@noble/*` JS cryptography; holds received downloads in a `Blob`. |

## Attacker Models

1. **Passive LAN eavesdropper** — captures packets on shared Wi-Fi to read file payloads, filenames, or clipboard text.
2. **Active LAN MitM** — intercepts WebSocket traffic to substitute ephemeral public keys, flip ciphertext/header bits, replay chunks, reorder chunks, or truncate transfers.
3. **Rogue LAN scanner / unauthorized device** — discovers the daemon port and attempts to pair or brute-force handshakes without scanning the QR code.
4. **Malicious webpage (DNS rebinding)** — instructs the user's browser to talk to the local daemon using an attacker-controlled `Host` header.
5. **Malicious or buggy paired client** — attempts path traversal (`../`, Windows device names, `.part` spoofing), oversized manifests, premature data before SAS approval, plaintext after authentication, or mismatched checksums.

## Cryptographic Protocol & Key Schedule

- **QR Fragment:** `http(s)://<lan-ip>:<port>/#sid=<uuid>&s=<b64url-128b>&k=<b64url-host-x25519-pub>`
  - Placed in the URL fragment (`#`) so `s` and `k` are never transmitted in HTTP requests or logged.
  - Client immediately scrubs the fragment with `history.replaceState(...)` on load (`nearwire/client_web/js/app.js`).
- **Handshake:**
  1. Client generates ephemeral X25519 keypair, sends `CLIENT_HELLO` with `client_public_key` and `proof = HMAC-SHA256(s, client_pub)`.
  2. Host verifies `proof` in constant time, rejects all-zero X25519 shared secrets, computes `transcript_hash = SHA-256(host_pub || client_pub || utf8(session_id))`, and replies with `SERVER_HELLO`.
  3. Client verifies `SERVER_HELLO.host_public_key` matches `k` from the QR code in constant time.
  4. Both derive `OKM = HKDF-SHA256(ikm=shared, salt=s, info=transcript_hash, len=96)`:
     - `k_c2h = OKM[0:32]` (client → host AES-GCM-256 key)
     - `k_h2c = OKM[32:64]` (host → client AES-GCM-256 key)
     - `sas_key = OKM[64:96]` (SAS derivation only)
  5. Both compute `SAS = (uint32_be(HMAC-SHA256(sas_key, transcript_hash)[:4]) % 1_000_000)` formatted as 6 zero-padded digits. **Never transmitted.**
  6. Host user compares screens and approves via terminal `y/n` or loopback-only API before `AUTHENTICATED`.
- **Authenticated Framing:**
  - Header (14 bytes, big-endian): `[1B frame_type][4B file_id][8B chunk_index][1B flags]`
  - Nonce (12 bytes): `[4B direction prefix ("C2H\0" or "H2C\0")][8B monotonic BE counter]`
  - AAD: `utf8(session_id) || header_14`
  - Control messages (`FILE_MANIFEST`, `FILE_ACCEPT`, `LIST_FILES`, `DOWNLOAD_REQUEST`, `TRANSFER_DONE`, `TEXT_MESSAGE`, `TEXT_ACK`, `ERROR`) are encrypted with `frame_type = 0x02` after authentication.
  - Cross-language parity verified byte-for-byte between Python (`cryptography`) and JS (`@noble/*`) in `tests/test_crypto_interop.py`.

## STRIDE Threat Register

| Threat ID | Category | Threat | Mitigation | Primary Code & Tests |
|---|---|---|---|---|
| **T-01** | Spoofing | Attacker connects without scanning the QR code | 128-bit secret `s` required for HMAC proof; one-use session token; 5 s handshake timeout; 5 min session TTL | `nearwire/core/crypto.py`, `nearwire/core/state.py`, `tests/test_transfer.py::test_bad_handshake_proof_fails_closed` |
| **T-02** | Spoofing | Active MitM substitutes X25519 public key | Client checks `host_pub` against QR `k`; both sides compute 6-digit SAS locally; host approval required before `AUTHENTICATED` | `nearwire/client_web/js/app.js`, `nearwire/core/state.py`, `tests/test_transfer.py::test_sas_rejection_fails_closed` |
| **T-03** | Tampering | Bit-flip in ciphertext, GCM tag, or 14-byte header | AES-GCM-256 with header + `session_id` bound in AAD; fails closed (`1008`) and deletes `.part` file | `nearwire/core/crypto.py`, `nearwire/core/framing.py`, `tests/test_crypto.py`, `tests/test_transfer.py::test_tampered_chunk_over_ws_fails_closed_and_cleans_partial` |
| **T-04** | Tampering | Replay, reordering, or cross-session frame injection | Monotonic counter nonces per direction, separate `C2H`/`H2C` keys, `session_id` in AAD, strict `chunk_index` checks | `nearwire/core/crypto.py`, `tests/test_crypto.py`, `tests/test_transfer.py::test_replayed_chunk_over_ws_fails_closed` |
| **T-05** | Tampering | Truncated or silently corrupted file | `FLAG_FINAL` required on final chunk + single-pass whole-file SHA-256 verified on `TRANSFER_DONE`; `.part` deleted on mismatch | `nearwire/core/transfer.py`, `nearwire/client_web/js/transfer.js`, `tests/test_transfer.py::test_upload_hash_mismatch_fails_closed_and_deletes_part` |
| **T-06** | Tampering | Path traversal, control chars, Windows reserved names, overwrite | Strict `sanitize_filename`, `confine_path`, collision auto-rename (`stem (N).ext`), `.part` suffix rejected on input | `nearwire/core/transfer.py`, `tests/test_transfer_core.py`, `tests/test_transfer.py::test_upload_collision_auto_renames` |
| **T-07** | Repudiation / Leakage | Secrets or SAS leaked in logs, JSON models, or HTTP history | URL fragment never sent to server; `SessionSecrets` uses `__slots__` with redacted `__repr__`; never attached to Pydantic `TransferSession` | `nearwire/core/state.py`, `nearwire/cli.py`, `tests/test_state.py::test_secrets_never_serialized_or_repr_leaked` |
| **T-08** | Information Disclosure | LAN eavesdropper reads filenames, sizes, or clipboard text | All post-handshake control messages encrypted as `frame_type = 0x02`; plaintext frames rejected with close `1008` | `nearwire/server/routes_ws.py`, `tests/test_transfer.py::test_plaintext_after_auth_fails_closed`, `tests/test_transfer.py::test_encrypted_text_sync_bidirectional` |
| **T-09** | Information Disclosure | Unintended public/wildcard exposure or LAN access to host API | Refuses `0.0.0.0` and public IPv4 binds (RFC 1918 or loopback only); host endpoints reject non-loopback clients with `403` | `nearwire/core/netinfo.py`, `nearwire/cli.py`, `nearwire/server/routes_api.py`, `tests/test_transfer.py::test_loopback_only_session_endpoints` |
| **T-10** | Denial of Service | OOM via multi-GB upload, oversized manifest, or huge text note | Constant-memory chunk streaming (2 GiB transfer verified at 59.69 MB peak RSS); manifest/file/session/text size caps enforced before disk writes | `nearwire/server/security.py`, `nearwire/core/transfer.py`, `tests/test_rss_streaming.py`, `tests/test_transfer.py::test_manifest_caps_enforced` |
| **T-11** | Denial of Service | Handshake brute-forcing from a LAN scanner | Per-IP `HandshakeRateLimiter` (5 failures / 60 s → 300 s cooldown) returns `RATE_LIMITED` | `nearwire/server/security.py`, `tests/test_security.py`, `tests/test_transfer.py::test_handshake_rate_limiting_blocks_repeated_failures` |
| **T-12** | Elevation / CSRF | DNS-rebinding attack against local daemon | Pure ASGI `HostHeaderMiddleware` allowlists bound IP/loopback on both HTTP (`400`) and WebSocket (`1008`) | `nearwire/server/security.py`, `tests/test_security.py`, `tests/test_transfer.py::test_host_header_blocks_dns_rebinding` |
| **T-13** | Tampering | Active on-path modification of client JS over HTTP | **Residual risk (see Honest Limitations).** Mitigated when running `nearwire start --tls` and verifying the terminal SHA-256 certificate fingerprint | `nearwire/core/tls.py`, `tests/test_tls.py` |

## Honest Limitations & Out of Scope

1. **Page integrity over plain HTTP.** Without `--tls`, the browser client JavaScript is served unauthenticated over `http://192.168.x.x`. An active attacker able to modify Wi-Fi traffic in flight can alter the served JS and defeat application-layer encryption. Running `nearwire start --tls` with an ephemeral ECDSA P-256 certificate and checking its SHA-256 fingerprint significantly reduces this risk (at the cost of a one-time browser warning).
2. **Pre-handshake network metadata.** While post-handshake filenames, sizes, manifests, and notes are encrypted, the server IP/port, WebSocket upgrade path (`/ws/{session_id}`), and traffic timing/volume remain observable on the LAN.
3. **Compromised endpoints.** NearWire does not protect against malware, malicious browser extensions, or shoulder-surfing on either the desktop or phone.
4. **AP/client isolation.** Campus, hotel, and public Wi-Fi networks frequently block peer-to-peer LAN traffic. Workaround: connect via a phone hotspot or the desktop's hotspot.
5. **Mobile browser receive memory.** Phone-to-desktop uploads stream via `File.slice()`, so memory stays flat. Desktop-to-phone downloads must assemble a `Blob` in browser memory, which is tight on mobile Safari. NearWire warns above `--mobile-warn-mb` (default `500 MiB`); the `< 100 MB` RAM guarantee applies strictly to the desktop daemon.
