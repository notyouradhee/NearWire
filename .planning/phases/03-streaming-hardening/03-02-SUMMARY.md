---
phase: 03-streaming-hardening
plan: 02
subsystem: security-integration
tags: [rate-limit, host-header, limits, part-files, sha256, cli]

requires:
  - phase: 03-01-streaming-transfer-core
    provides: nearwire/core/transfer.py
provides:
  - TransferLimits, HandshakeRateLimiter, and pure ASGI HostHeaderMiddleware (security.py)
  - Hardened routes_ws.py using StreamingFileWriter/StreamingFileReader, SHA-256 verification, caps, and rate limiting
  - CLI --dest (default ./nearwire_received), --max-file-gb, and --mobile-warn-mb flags
affects: [03-03-browser-hash-2gb-rss-verify]

key-files:
  created:
    - nearwire/server/security.py
    - tests/test_security.py
  modified:
    - nearwire/server/app.py
    - nearwire/server/routes_ws.py
    - nearwire/cli.py
    - tests/test_transfer.py
    - tests/test_netinfo.py

requirements-completed: [REQ-streaming-hardening]
completed: 2026-12-23
status: complete
---

# Phase 3 Plan 02: Security Hardening, Server & CLI Integration Summary

**Pure ASGI `Host` guard, per-IP handshake rate limiter, manifest/size caps, `.part` atomic SHA-256 streaming in `routes_ws.py`, and `--dest` CLI flag**

## Task Commits
1. **Security hardening module & tests** - `4de62c6` (feat)
2. **Server & CLI integration** - `63eeeea` (feat)

## Verification
- `.\venv\Scripts\pytest -v` — 94 passed in 1.34s (including DNS-rebinding `Host` block, rate-limiting cooldown, manifest/size caps, collision auto-rename, hash mismatch `.part` cleanup, and `--dest` CLI wiring).
