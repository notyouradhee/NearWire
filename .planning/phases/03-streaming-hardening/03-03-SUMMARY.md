---
phase: 03-streaming-hardening
plan: 03
subsystem: verification-and-browser
tags: [sha256, mobile-warning, rss-proof, 2gb, benchmark]

requires:
  - phase: 03-02-security-hardening-integration
    provides: hardened server routes, security middleware, and StreamingFileWriter/Reader
provides:
  - Browser single-pass streaming SHA-256 verification and configurable mobile receive warning
  - Updated encrypted benchmark supporting SHA-256 TRANSFER_DONE protocol
  - Isolated daemon subprocess 2 GiB flat-memory RSS proof (59.69 MB peak < 100 MB)
  - Updated README documenting verified throughput and flat-memory results
affects: [04-extras]

key-files:
  created:
    - tests/test_rss_streaming.py
  modified:
    - nearwire/client_web/js/crypto.js
    - nearwire/client_web/js/transfer.js
    - nearwire/client_web/js/app.js
    - nearwire/client_web/index.html
    - nearwire/client_web/css/style.css
    - tests/js_vector_runner.mjs
    - tests/test_crypto_interop.py
    - bench/bench_throughput.py
    - pyproject.toml
    - README.md

requirements-completed: [REQ-streaming-hardening]
completed: 2026-12-23
status: complete
---

# Phase 3 Plan 03: Browser Streaming SHA-256, 2 GiB RSS Proof & Verification Summary

**Single-pass browser SHA-256, 500 MiB mobile warning banner, updated encrypted benchmark, and verified 2 GiB transfer at 59.69 MB peak daemon RSS**

## Task Commits
1. **Browser single-pass SHA-256 & mobile receive warning** - `3f9f731` (feat)
2. **Updated encrypted benchmark for SHA-256 `TRANSFER_DONE`** - `fb4d98d` (perf)
3. **Isolated 2 GiB < 100 MB daemon RSS proof** - `58fb7d3` (test)

## Measured Results
- **16 MiB encrypted upload:** `current=53.61 MB`, `peak=54.94 MB` (< 100 MB)
- **2 GiB (`2,048 × 1 MiB`) encrypted upload:** `current=53.34 MB`, `peak=59.69 MB` (< 100 MB, +4.75 MB delta for 128× payload)
- **32 MiB loopback benchmark (`256 KiB` chunks):** `21.7 MB/s` up / `22.0 MB/s` down (`OK`)
