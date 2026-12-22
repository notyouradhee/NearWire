---
phase: 03-streaming-hardening
plan: 03
type: execute
wave: 3
depends_on: [03-02]
files_modified:
  - nearwire/client_web/js/transfer.js
  - nearwire/client_web/js/app.js
  - tests/test_rss_streaming.py
  - bench/bench_throughput.py
  - README.md
autonomous: true
requirements: [REQ-streaming-hardening]
must_haves:
  truths:
    - Browser client computes single-pass streaming SHA-256 on upload and verifies SHA-256 on download
    - Browser client warns when downloading files larger than mobile_receive_warn_bytes (default 500 MiB)
    - 2 GiB streaming transfer keeps daemon peak RSS under 100 MB with verified SHA-256
    - Phase 3 verification passes and README reflects verified guarantees
---

# Plan 03-03: Browser Streaming SHA-256, 2 GiB RSS Proof & Verification

*To be refined after Plan 03-02 review hand-back.*

## Planned Scope
1. Update browser `transfer.js` and `app.js` for single-pass streaming SHA-256 via `sha256.create()` and configurable mobile receive warning.
2. Add automated 2 GiB streaming transfer RSS test asserting daemon peak RSS stays under 100 MB.
3. Update `bench/bench_throughput.py` for the `TRANSFER_DONE` SHA-256 protocol, update `README.md`, and complete Phase 3 verification.
