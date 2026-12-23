---
phase: 04-extras
plan: 02
type: execute
wave: 2
depends_on: [04-01]
files_modified:
  - nearwire/server/security.py
  - nearwire/core/state.py
  - nearwire/server/routes_api.py
  - nearwire/server/routes_ws.py
  - nearwire/cli.py
  - nearwire/client_web/index.html
  - nearwire/client_web/css/style.css
  - nearwire/client_web/js/transfer.js
  - nearwire/client_web/js/app.js
  - tests/test_transfer.py
autonomous: true
requirements: [REQ-extras]
must_haves:
  truths:
    - Bidirectional AES-GCM encrypted TEXT_MESSAGE sync works Phone↔PC with 64 KiB cap
    - Loopback-only host API endpoints expose inbox and outbound text queueing (403 on LAN clients)
    - Browser client renders live MB/s speed and ETA progress plus encrypted clipboard notes with Copy button
---

# Plan 04-02: Encrypted Text/Clipboard Sync & Live Speed/ETA UI

## Tasks
1. Add `max_text_bytes`, `text_inbox`, `outbound_queue`, loopback `/messages` and `/text` endpoints, WebSocket multiplexing, CLI terminal printout, and E2E tests.
2. Add browser clipboard/notes UI (with HTTP copy fallback) and live MB/s & ETA progress bars.
