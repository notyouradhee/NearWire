---
phase: 02-crypto-and-pairing
plan: 01
type: execute
wave: 1
depends_on: []
files_modified:
  - nearwire/core/framing.py
  - nearwire/core/crypto.py
  - nearwire/core/state.py
  - tests/test_framing.py
  - tests/test_crypto.py
  - tests/test_state.py
autonomous: true
requirements: [REQ-crypto-pairing]
must_haves:
  truths:
    - 14-byte big-endian binary header packs/unpacks deterministically and rejects invalid types/flags/truncation
    - X25519 + HKDF-SHA256 + 6-digit SAS + directional AES-GCM-256 with AAD fail closed on tamper, replay, reordering, truncation, and low-order keys
    - Session state machine enforces valid lifecycle transitions and keeps all secrets out of TransferSession serialization and repr()
---

# Plan 02-01: Python Crypto, Binary Framing, and Session State

## Tasks
1. **Binary framing (`nearwire/core/framing.py`, `tests/test_framing.py`):** Implement `FRAME_DATA`/`FRAME_CONTROL`, `FLAG_NONE`/`FLAG_FINAL`, `pack_header`, `unpack_header`, and `split_frame` with strict validation.
2. **Python crypto core (`nearwire/core/crypto.py`, `tests/test_crypto.py`):** Implement X25519, HMAC proof, transcript hash, HKDF-SHA256, 6-digit local SAS, `DirectionalCipher`, and `SessionChannel` (data + encrypted control frames).
3. **Session state machine (`nearwire/core/state.py`, `tests/test_state.py`):** Implement Pydantic v2 `TransferSession`/`FileMetadata`, non-serializable `__slots__` `SessionSecrets` with redacted `__repr__`, and `SessionManager` enforcing transitions, TTL expiry, and SAS approval/rejection.
