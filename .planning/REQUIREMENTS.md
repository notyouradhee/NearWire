# Requirements

## REQ-working-core
- source: nearwire_spec.md
- description: Working core, unencrypted
- acceptance: phone-to-PC and PC-to-phone transfer works; throughput measured
- scope: Phase 1
- status: Complete (2026-10-26)

## REQ-crypto-pairing
- source: nearwire_spec.md
- description: Crypto and pairing
- acceptance: Python and JS interoperate; tamper, replay and truncation tests all fail closed
- scope: Phase 2
- status: Complete (2026-12-23)

## REQ-streaming-hardening
- source: nearwire_spec.md
- description: Streaming hardening and backpressure
- acceptance: 2 GB transfer under 100 MB daemon RSS; hash verified
- scope: Phase 3
- status: Complete (2026-12-23)

## REQ-extras
- source: nearwire_spec.md
- description: Extras
- acceptance: README contains results table and conclusion; --tls, encrypted clipboard sync, and THREAT_MODEL.md added
- scope: Phase 4
- status: Complete (2026-12-23)
