---
phase: 03-streaming-hardening
plan: 01
type: execute
wave: 1
depends_on: []
files_modified:
  - nearwire/core/transfer.py
  - tests/test_transfer_core.py
autonomous: true
requirements: [REQ-streaming-hardening]
must_haves:
  truths:
    - Incoming files stream into unique .part temp files and atomically rename with collision auto-rename (D-03-02)
    - Single-pass streaming SHA-256 verifies on TRANSFER_DONE (and optional manifest hash); mismatch deletes .part and fails closed (D-03-03)
    - Filename sanitization blocks path traversal, control chars, Windows reserved names, and directory escape
    - Cross-platform process RSS helper reports working set and peak bytes
---

# Plan 03-01: Streaming Transfer Core (`.part`, Auto-Rename & Incremental SHA-256)

## Tasks
1. Create `nearwire/core/transfer.py` with `TransferError`, `sanitize_filename`, `confine_path`, `resolve_collision_path`, `StreamingFileWriter`, `StreamingFileReader`, and `get_process_rss_bytes`.
2. Add comprehensive unit tests in `tests/test_transfer_core.py`.
