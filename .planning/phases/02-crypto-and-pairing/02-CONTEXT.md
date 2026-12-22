# Phase 2 Context: Crypto and Pairing

**Phase:** 02-crypto-and-pairing
**Created:** 2026-12-23
**Status:** Ready for execution

## Locked Decisions

### D-02-01 — Host SAS Approval Mechanism
- **Decision:** Terminal `y/n` prompt in `nearwire start` **plus** loopback-only (`127.0.0.1` / `::1`) approve/reject HTTP API endpoints.
- **Rationale:** Keeps CLI usage immediate and zero-friction while providing a clean, testable local API for automated tests and an optional future desktop host UI. Non-loopback clients must be rejected.

### D-02-02 — Post-Handshake Control Frame Encryption
- **Decision:** After the session reaches `AUTHENTICATED`, wrap all JSON control messages (`FILE_MANIFEST`, `FILE_ACCEPT`, `TRANSFER_DONE`, `ERROR`, download requests) as AES-GCM-256 encrypted binary frames (`frame_type = 0x02`) alongside data frames (`frame_type = 0x01`).
- **Rationale:** Hides filenames, file sizes, and transfer metadata from passive LAN observers after pairing completes, matching the recommendation in `nearwire_spec.md` Section 9.

## Crypto Protocol Parameters
- **Key exchange:** Ephemeral X25519 (raw 32-byte keys, all-zero shared secret rejected).
- **Pairing secret `s`:** 128-bit random (`os.urandom(16)`), transmitted only in the QR URL fragment (`#sid=...&s=...&k=...`).
- **Handshake proof:** `HMAC-SHA256(key=s, msg=client_pub)`.
- **Transcript hash:** `SHA-256(host_pub || client_pub || utf8(session_id))`.
- **KDF:** `HKDF-SHA256(ikm=shared, salt=s, info=transcript_hash, length=96)` -> `k_c2h` (0..32), `k_h2c` (32..64), `sas_key` (64..96).
- **SAS:** `int.from_bytes(HMAC-SHA256(sas_key, transcript_hash)[:4], "big") % 1_000_000` formatted as 6 zero-padded digits. Computed locally on each side; never transmitted.
- **AEAD:** AES-GCM-256 with separate keys and 4-byte prefixes per direction (`C2H\x00`, `H2C\x00`), 8-byte big-endian counter, 14-byte header (`>BIQB`: `frame_type`, `file_id`, `chunk_index`, `flags`), and AAD = `utf8(session_id) || header_14`.
- **Browser crypto:** Offline vendored `@noble/curves@2.5.2`, `@noble/hashes@2.5.1`, `@noble/ciphers@2.5.0` ESM bundle so encryption works on plain `http://192.168.x.x`.
