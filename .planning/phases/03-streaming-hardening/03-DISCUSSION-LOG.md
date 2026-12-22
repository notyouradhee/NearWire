# Phase 3: Streaming hardening - Discussion Log

**Date:** 2026-12-23
**Phase:** 03-streaming-hardening

## Selected Areas
1. Save location & filename collisions
2. Incremental SHA-256 hash timing

## Questions & Selections

### Save Location
- **Options presented:**
  - `~/Downloads/NearWire` by default, overridable via `--dest` (Recommended)
  - Current working directory (`./nearwire_received`), overridable via `--dest`
  - System temp directory, overridable via `--dest`
- **Selected:** Current working directory (`./nearwire_received`), overridable via `--dest` (`D-03-01`).

### Filename Collisions
- **Options presented:**
  - Auto-rename on collision (`slides (1).pdf`, `slides (2).pdf`) (Recommended)
  - Reject with `FILE_EXISTS` error
  - Atomic overwrite
- **Selected:** Auto-rename on collision (`D-03-02`).

### Whole-File SHA-256 Hashing
- **Options presented:**
  - Single-pass streaming SHA-256 verified on `TRANSFER_DONE`, plus optional pre-declared hash in `FILE_MANIFEST` (Recommended)
  - Strict pre-hash in `FILE_MANIFEST` (two passes)
- **Selected:** Single-pass streaming SHA-256 verified on `TRANSFER_DONE`, plus optional pre-declared hash (`D-03-03`).

## Agent's Discretion
- Transfer caps, 500 MiB mobile receive warning, per-IP handshake rate limits, and `Host` header validation follow `nearwire_spec.md` Section 7–8 defaults.
