# Phase 4: Extras - Context

**Gathered:** 2026-12-23
**Status:** Ready for planning

<domain>
## Phase Boundary

Deliver the selected zero-dependency portfolio extras: optional `--tls` mode with ephemeral self-signed ECDSA P-256 certificate, bidirectional AES-GCM encrypted text/clipboard sync with live speed/ETA progress UI, `docs/THREAT_MODEL.md`, and finalized `README.md` with comparison vs PairDrop/LocalSend/croc and benchmark conclusion.
</domain>

<decisions>
## Implementation Decisions

### Optional TLS Mode
- **D-04-01:** `nearwire start --tls` generates an ephemeral self-signed ECDSA P-256 certificate via `cryptography`, serves HTTPS/WSS, encodes `https://...` in the QR URL fragment, and prints the SHA-256 certificate fingerprint in the terminal.

### Encrypted Text / Clipboard Sync & Live Progress UI
- **D-04-02:** Bidirectional AES-GCM encrypted `TEXT_MESSAGE` sync (Phone↔PC, 64 KiB cap, loopback-only host inbox/send HTTP endpoints, one-click Copy button with HTTP fallback) plus live MB/s speed and ETA progress readouts on uploads and downloads.

### Portfolio Documentation
- **D-04-03:** Add `docs/THREAT_MODEL.md` (assets, attacker models, STRIDE table, honest limitations) and finalize `README.md` with comparison vs PairDrop/LocalSend/croc and a written benchmark conclusion.
</decisions>

<canonical_refs>
- `nearwire_spec.md` — Sections 3 (Optional TLS mode), 9 (Known limitations), 12 (Phase 4 exit criterion), and 13 (Portfolio notes).
</canonical_refs>

<deferred>
## Deferred Ideas
- **mDNS desktop discovery** (`zeroconf` `_nearwire._tcp.local.`) — not selected; QR already carries the address.
- **Experimental `aiortc` WebRTC DataChannel benchmark** — not selected; avoids heavy native PyAV dependency.
</deferred>
