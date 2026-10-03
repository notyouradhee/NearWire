## Memory Constraint
- source: nearwire_spec.md
- type: nfr
- content: 2 GB file transfer must stay under 100 MB daemon RSS. Never hold whole file in memory. Chunk size 64 KiB.

## Security Constraints
- source: nearwire_spec.md
- type: nfr
- content: Bind to RFC 1918 addresses only. Validate Host header. One-time tokens. Sanitize filenames.

## Data Models
- source: nearwire_spec.md
- type: schema
- content: Pydantic FileMetadata and TransferSession (no secrets stored).
