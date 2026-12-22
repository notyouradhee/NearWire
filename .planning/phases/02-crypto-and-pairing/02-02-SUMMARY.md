---
phase: 02-crypto-and-pairing
plan: 02
subsystem: crypto-js
tags: [noble, esm, interop, vectors, aes-gcm, x25519]

requires:
  - phase: 02-01-python-crypto-framing-state
    provides: nearwire/core/framing.py and nearwire/core/crypto.py
provides:
  - Offline vendored @noble/* ESM bundle (50.0 KB minified, zero CDN dependencies)
  - Pure-ESM browser crypto mirror (nearwire/client_web/js/crypto.js)
  - Automated Python↔Node vector interop & fail-closed attack tests
affects: [02-03-encrypted-protocol-ui]

tech-stack:
  added: ["@noble/curves@2.5.2", "@noble/hashes@2.5.1", "@noble/ciphers@2.5.0"]
  patterns: [vendored-esm-crypto, cross-language-test-vectors]

key-files:
  created:
    - nearwire/client_web/js/vendor/noble.js
    - nearwire/client_web/js/crypto.js
    - tests/js_vector_runner.mjs
    - tests/test_crypto_interop.py

requirements-completed: [REQ-crypto-pairing]
completed: 2026-12-23
status: complete
---

# Phase 2 Plan 02: Vendored `@noble/*` JS Crypto & Interop Summary

**50 KB offline `@noble/*` ESM bundle, byte-identical JS crypto mirror, and passing Python↔Node interop + attack tests**

## Task Commits
1. **Vendor offline `@noble/*` ESM bundle** - `59297c9` (chore)
2. **Browser JS crypto & Python↔JS interop tests** - committed in Plan 02-02

## Verification
- `node` ESM check confirmed exports: `gcm,hkdf,hmac,sha256,x25519` (51,229 bytes).
- `.\venv\Scripts\pytest -v` — 51 passed in 0.65s:
  - Byte-identical `host_pub`, `client_pub`, `shared_secret`, `proof`, `transcript_hash`, `k_c2h`, `k_h2c`, `sas_key`, `sas`.
  - Byte-identical encrypted data & control frames in both directions (`c2h` and `h2c`).
  - JS rejected all 7 fail-closed attack vectors (tampered ciphertext, tampered tag, tampered header/AAD, replay, reordering, truncation, all-zero X25519 public key).
