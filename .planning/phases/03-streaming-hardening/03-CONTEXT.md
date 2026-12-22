# Phase 3: Streaming hardening - Context

**Gathered:** 2026-12-23
**Status:** Ready for planning

<domain>
## Phase Boundary

Harden streaming transfers and network defenses: atomic `.part` file writes with collision handling, incremental whole-file SHA-256 integrity verification, manifest/file-size caps, per-IP failed-handshake rate limiting, `Host` header validation, configurable mobile receive warning, and an automated 2 GiB transfer test asserting daemon peak RSS stays under 100 MB.
</domain>

<decisions>
## Implementation Decisions

### Save Location & Destination Flag
- **D-03-01:** Save received files to `./nearwire_received` in the current working directory by default, overridable via `nearwire start --dest <dir>` (auto-created on startup).

### Filename Collisions
- **D-03-02:** Auto-rename on collision (`slides (1).pdf`, `slides (2).pdf`, ...) when promoting `.part` to final filename — never silently overwrite existing files.

### Whole-File SHA-256 Integrity
- **D-03-03:** Single-pass streaming SHA-256 computed as chunks flow and verified on `TRANSFER_DONE` (plus optional pre-declared `sha256` in `FILE_MANIFEST` when provided). Any mismatch fails closed with `HASH_MISMATCH` and deletes the `.part` file.

### Agent's Discretion (Spec Defaults)
- **Transfer limits:** 64 KiB max manifest bytes, 50 files per manifest, 10 GiB max single file size, 20 GiB max total session bytes, 500 MiB configurable mobile receive warning threshold.
- **Rate limiting:** 5 failed handshakes per source IP within 60 seconds triggers a 300-second cooldown (`RATE_LIMITED`).
- **Host header validation:** Pure ASGI middleware enforcing allowlist of bound LAN interface + loopback hosts on both HTTP and WebSocket scopes (blocks DNS rebinding).
</decisions>

<canonical_refs>
## Canonical References

- `nearwire_spec.md` — Sections 6 (Flow control and memory), 7 (Mobile receive limits), 8 (Security hardening), and 12 (Phase 3 exit criterion: 2 GB transfer under 100 MB daemon RSS; hash verified).
</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `nearwire/core/crypto.py` — `SessionChannel` (data & encrypted control frames, `FLAG_FINAL`).
- `nearwire/core/state.py` — `SessionManager` lifecycle and thread-safe SAS approval.
- `nearwire/client_web/js/vendor/noble.js` — already exports `sha256` with streaming `sha256.create()`.

### Integration Points
- `nearwire/server/routes_ws.py` — replaces direct file `open()`/`write()` with `StreamingFileWriter`/`StreamingFileReader` and adds limit/rate-limit enforcement.
- `nearwire/server/app.py` — wraps FastAPI with `HostHeaderMiddleware` and accepts `limits`/`rate_limiter`/`allowed_hosts`.
- `nearwire/cli.py` — adds `--dest`, `--max-file-gb`, and `--mobile-warn-mb` flags.
</code_context>

<deferred>
## Deferred Ideas

None — resume/retry, clipboard sync, mDNS, and `--tls` stay in Phase 4 per `nearwire_spec.md`.
</deferred>
