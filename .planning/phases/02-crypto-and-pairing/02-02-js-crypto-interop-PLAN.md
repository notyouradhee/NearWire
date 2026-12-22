---
phase: 02-crypto-and-pairing
plan: 02
type: execute
wave: 2
depends_on: [02-01]
files_modified:
  - nearwire/client_web/js/vendor/noble.js
  - nearwire/client_web/js/crypto.js
  - tests/js_vector_runner.mjs
  - tests/test_crypto_interop.py
autonomous: true
requirements: [REQ-crypto-pairing]
must_haves:
  truths:
    - Offline vendored @noble/* ESM bundle exports x25519, sha256, hkdf, hmac, gcm without any CDN or build step at runtime
    - JS crypto.js produces byte-identical X25519 shared secrets, proofs, transcript hashes, HKDF keys, 6-digit SAS, and AES-GCM frames matching Python
    - JS fails closed on tampered ciphertext/tag/header, replay, reordering, truncation, and all-zero X25519 public key
---

# Plan 02-02: Vendored `@noble/*` JS Crypto & Python↔JS Interop

## Tasks
1. **Vendor offline ESM bundle (`nearwire/client_web/js/vendor/noble.js`):** Bundle `@noble/curves@2.5.2`, `@noble/hashes@2.5.1`, and `@noble/ciphers@2.5.0` via `esbuild` into a single local ESM module with MIT license banner.
2. **Browser JS crypto mirror & interop suite (`nearwire/client_web/js/crypto.js`, `tests/js_vector_runner.mjs`, `tests/test_crypto_interop.py`):** Implement the exact JS mirror of `framing.py`/`crypto.py` and verify byte-identical vectors and fail-closed attacks between Python and Node.
