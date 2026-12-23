---
phase: 04-extras
plan: 01
type: execute
wave: 1
depends_on: []
files_modified:
  - nearwire/core/tls.py
  - nearwire/cli.py
  - tests/test_tls.py
autonomous: true
requirements: [REQ-extras]
must_haves:
  truths:
    - nearwire start --tls generates an ephemeral self-signed ECDSA P-256 cert with SANs and cleans it up on exit
    - QR URL uses https:// scheme and CLI prints the SHA-256 certificate fingerprint
    - Generated cert/key pair loads cleanly in Python ssl.SSLContext
---

# Plan 04-01: Optional `--tls` Mode

## Tasks
1. Create `nearwire/core/tls.py` with `TLSCertBundle`, `format_fingerprint`, and `generate_self_signed_cert`.
2. Add `--tls` flag to `nearwire/cli.py` and pass `ssl_certfile`/`ssl_keyfile` to Uvicorn.
3. Add unit tests in `tests/test_tls.py`.
