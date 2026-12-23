---
phase: 04-extras
plan: 01
subsystem: tls
tags: [tls, https, wss, ecdsa, x509, fingerprint]

requires:
  - phase: 03-streaming-hardening
    provides: nearwire CLI and FastAPI app
provides:
  - Ephemeral self-signed ECDSA P-256 certificate generator with SANs and SHA-256 fingerprint (tls.py)
  - Optional `nearwire start --tls` mode serving HTTPS/WSS with automatic cleanup on exit
affects: [04-03-threat-model-and-portfolio-readme]

key-files:
  created:
    - nearwire/core/tls.py
    - tests/test_tls.py
  modified:
    - nearwire/cli.py

requirements-completed: [REQ-extras]
completed: 2026-12-23
status: complete
---

# Phase 4 Plan 01: Optional `--tls` Mode Summary

**Zero-dependency ephemeral self-signed ECDSA P-256 HTTPS/WSS mode with terminal SHA-256 fingerprint verification**

## Task Commits
1. **Optional `--tls` mode & tests** - `e8290cd` (feat)

## Verification
- `.\venv\Scripts\pytest -v -m "not slow"` — 97 passed, 1 deselected.
