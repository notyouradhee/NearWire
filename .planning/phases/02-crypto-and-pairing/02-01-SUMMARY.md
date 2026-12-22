---
phase: 02-crypto-and-pairing
plan: 01
subsystem: crypto
tags: [x25519, hkdf, aes-gcm, sas, framing, state-machine]

requires:
  - phase: 01-working-core-unencrypted
    provides: nearwire package layout and pytest suite
provides:
  - 14-byte big-endian binary frame encoder/decoder (framing.py)
  - X25519, HMAC proof, HKDF-SHA256, 6-digit SAS, and AES-GCM-256 framing (crypto.py)
  - Session lifecycle state machine and non-serializable SessionSecrets (state.py)
affects: [02-02-js-crypto-interop, 02-03-encrypted-protocol-ui]

tech-stack:
  added: [cryptography]
  patterns: [directional-counter-nonce, aad-bound-header, redacted-secrets-container]

key-files:
  created:
    - nearwire/core/framing.py
    - nearwire/core/crypto.py
    - nearwire/core/state.py
    - tests/test_framing.py
    - tests/test_crypto.py
    - tests/test_state.py

key-decisions:
  - "Separate AES-GCM keys and 4-byte prefixes per direction (C2H\\x00, H2C\\x00) with strictly monotonic counter nonces"
  - "Wrap post-handshake JSON control messages as AES-GCM frames (frame_type=0x02) with strict sequence enforcement"
  - "Hold secrets strictly inside __slots__ SessionSecrets with redacted __repr__, never in Pydantic TransferSession"

requirements-completed: [REQ-crypto-pairing]
completed: 2026-12-23
status: complete
---

# Phase 2 Plan 01: Python Crypto, Framing & Session State Summary

**14-byte binary framing, X25519/HKDF-SHA256/6-digit SAS/AES-GCM-256 channel, and fail-closed session state machine**

## Task Commits
1. **Binary framing** - `2a84ea6` (feat)
2. **Python cryptographic core** - `c812c52` (feat)
3. **Session state machine & SessionSecrets** - `34a6cac` (feat)

## Verification
- `.\venv\Scripts\pytest -v` — 50 passed in 0.61s (including tamper, tag-flip, AAD-flip, replay, reordering, truncation, cross-session replay, low-order X25519 key, illegal transition, expiry, and secret-serialization tests).
