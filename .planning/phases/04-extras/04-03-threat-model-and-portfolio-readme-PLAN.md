---
phase: 04-extras
plan: 03
type: execute
wave: 3
depends_on: [04-02]
files_modified:
  - docs/THREAT_MODEL.md
  - README.md
autonomous: true
requirements: [REQ-extras]
must_haves:
  truths:
    - docs/THREAT_MODEL.md covers assets, attacker models, STRIDE table with file/test citations, and honest limitations
    - README.md includes comparison vs PairDrop/LocalSend/croc, --tls and clipboard docs, and written benchmark conclusion
    - Phase 4 verification passes and all 4 roadmap phases are marked complete
---

# Plan 04-03: Threat Model, Final Portfolio README & Verification

## Tasks
1. Write `docs/THREAT_MODEL.md`.
2. Finalize `README.md` with comparison table, `--tls`/clipboard docs, and benchmark conclusion.
3. Run Phase 4 verification fingerprint, mark Phase 4 complete, update `ROADMAP.md` & `REQUIREMENTS.md`, and push.
