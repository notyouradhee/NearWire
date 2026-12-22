---
phase: 03-streaming-hardening
plan: 02
type: execute
wave: 2
depends_on: [03-01]
files_modified:
  - nearwire/server/security.py
  - nearwire/server/routes_ws.py
  - nearwire/server/app.py
  - nearwire/cli.py
  - tests/test_security.py
  - tests/test_transfer.py
  - tests/test_netinfo.py
autonomous: true
requirements: [REQ-streaming-hardening]
must_haves:
  truths:
    - Pure ASGI HostHeaderMiddleware blocks disallowed Host headers on both HTTP (400) and WebSocket (1008)
    - Per-IP HandshakeRateLimiter blocks repeated failed handshakes during cooldown window
    - Manifest size, file count, single-file size, and total session size caps are enforced before creating .part files
    - CLI defaults save location to ./nearwire_received with --dest, --max-file-gb, and --mobile-warn-mb flags (D-03-01)
---

# Plan 03-02: Security Hardening, Server & CLI Integration

## Tasks
1. Implement `TransferLimits`, `HandshakeRateLimiter`, and `HostHeaderMiddleware` in `nearwire/server/security.py` with unit tests in `tests/test_security.py`.
2. Integrate streaming writer/reader, SHA-256 verification, rate limiter, caps, `Host` guard, and `--dest` CLI flag into `routes_ws.py`, `app.py`, and `cli.py`, updating `tests/test_transfer.py` and `tests/test_netinfo.py`.
