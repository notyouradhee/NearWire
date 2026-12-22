---
phase: 02-crypto-and-pairing
plan: 03
type: execute
wave: 3
depends_on: [02-02]
files_modified:
  - nearwire/server/routes_api.py
  - nearwire/server/routes_ws.py
  - nearwire/server/app.py
  - nearwire/cli.py
  - nearwire/client_web/index.html
  - nearwire/client_web/js/app.js
  - nearwire/client_web/js/transfer.js
  - nearwire/client_web/css/style.css
  - tests/test_pairing_e2e.py
  - bench/bench_throughput.py
autonomous: false
requirements: [REQ-crypto-pairing]
must_haves:
  truths:
    - QR URL carries sid, pairing secret, and host pubkey exclusively in the URL fragment
    - Host approves/rejects the 6-digit SAS via terminal y/n prompt or loopback-only HTTP endpoint
    - All post-handshake control and data frames are encrypted with AES-GCM-256
    - Encrypted throughput is benchmarked and Phase 2 verification passes
---

# Plan 02-03: Encrypted Protocol, Host Approval, Browser Client UI & Benchmarks

*To be refined in detail after Plan 02-02 review hand-back.*

## Planned Scope
1. Loopback-only SAS approval/rejection endpoints (`routes_api.py`) and encrypted WebSocket handshake + transfer route (`routes_ws.py`).
2. `nearwire start` QR URL fragment generation and interactive terminal `y/n` SAS prompt.
3. Zero-install browser client wired to `crypto.js` for pairing, SAS display, and encrypted chunked upload/download.
4. End-to-end encrypted transfer tests (including tamper/replay/truncation rejection), encrypted benchmark comparison, and Phase 2 verification.
