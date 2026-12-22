---
phase: 03-streaming-hardening
plan: 01
subsystem: transfer-core
tags: [streaming, sha256, part-files, collision-rename, rss]

requires:
  - phase: 02-crypto-and-pairing
    provides: nearwire core package and framing/crypto primitives
provides:
  - Hardened sanitize_filename, confine_path, and collision auto-rename (resolve_collision_path)
  - StreamingFileWriter (.part temp file, single-pass SHA-256, atomic os.replace, fail-closed cleanup)
  - StreamingFileReader (chunked disk reader with incremental SHA-256)
  - Cross-platform stdlib get_process_rss_bytes()
affects: [03-02-security-hardening-integration, 03-03-browser-hash-2gb-rss-verify]

key-files:
  created:
    - nearwire/core/transfer.py
    - tests/test_transfer_core.py

requirements-completed: [REQ-streaming-hardening]
completed: 2026-12-23
status: complete
---

# Phase 3 Plan 01: Streaming Transfer Core Summary

**Atomic `.part` streaming writer, `stem (N).ext` collision auto-rename, single-pass SHA-256 verification, and stdlib RSS helper**

## Task Commits
1. **Streaming transfer core & tests** - `ddc45ef` (feat)

## Verification
- `.\venv\Scripts\pytest -v` — 85 passed in 1.54s.
