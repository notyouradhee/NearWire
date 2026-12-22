---
phase: 02-crypto-and-pairing
plan: 03
subsystem: server-client
tags: [websocket, sas, aes-gcm, loopback-api, browser-ui, benchmark]

requires:
  - phase: 02-01-python-crypto-framing-state
    provides: framing.py, crypto.py, state.py
  - phase: 02-02-js-crypto-interop
    provides: offline vendored @noble/* bundle and crypto.js
provides:
  - Loopback-only session control HTTP API (routes_api.py)
  - Encrypted WebSocket handshake, SAS gate, and post-handshake control/data handler (routes_ws.py)
  - QR URL-fragment generation and interactive terminal y/n SAS prompt (cli.py)
  - Zero-install encrypted browser client wired to @noble/* (index.html, css/style.css, js/app.js, js/transfer.js)
  - Encrypted AES-GCM-256 loopback throughput benchmark & README comparison
affects: [03-streaming-hardening, 04-extras]

tech-stack:
  added: []
  patterns: [loopback-only-control-api, post-handshake-encrypted-control, fail-closed-partial-cleanup]

key-files:
  created:
    - nearwire/server/routes_api.py
    - nearwire/server/routes_ws.py
    - nearwire/client_web/css/style.css
    - nearwire/client_web/js/app.js
    - nearwire/client_web/js/transfer.js
  modified:
    - nearwire/core/state.py
    - nearwire/server/app.py
    - nearwire/cli.py
    - nearwire/client_web/index.html
    - tests/test_state.py
    - tests/test_transfer.py
    - tests/test_netinfo.py
    - bench/bench_throughput.py
    - README.md

key-decisions:
  - "Host SAS approval via terminal y/n prompt plus loopback-only (127.0.0.1/::1) HTTP endpoints (D-02-01)"
  - "All post-handshake control frames encrypted as AES-GCM-256 frame_type=0x02; plaintext rejected with close 1008 (D-02-02)"
  - "Partial uploads deleted automatically whenever a transfer fails verification or disconnects before FLAG_FINAL"

requirements-completed: [REQ-crypto-pairing]
completed: 2026-12-23
status: complete
---

# Phase 2 Plan 03: Encrypted Protocol, Host Approval & Browser Client Summary

**End-to-end encrypted WebSocket protocol, loopback-only + terminal SAS approval, offline `@noble/*` browser UI, and measured AES-GCM-256 benchmarks**

## Task Commits
1. **Thread-safe SAS approval waiting** - `e7324a4` (feat)
2. **Encrypted server routes & fail-closed E2E tests** - `a1e3d51` (feat)
3. **CLI QR fragment & terminal SAS prompt** - `e453bd5` (feat)
4. **Encrypted browser client UI** - `d2ff514` (feat)
5. **AES-GCM-256 benchmark & README comparison** - `07fbbb7` (perf)

## Benchmarks (32 MiB loopback, `127.0.0.1`)
- **64 KiB:** 17.5 MB/s up / 17.2 MB/s down (OK) vs 22.8 / 22.8 unencrypted
- **256 KiB:** 18.5 MB/s up / 18.0 MB/s down (OK) vs 21.8 / 23.4 unencrypted
- **1024 KiB:** 17.5 MB/s up / 17.4 MB/s down (OK) vs 21.8 / 22.7 unencrypted

## Verification
- `node --check` passed on `app.js`, `transfer.js`, and `crypto.js`.
- All 6 static client routes returned HTTP 200.
- `.\venv\Scripts\pytest -v` — 58 passed.
