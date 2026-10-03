# Phase 1: Working core, unencrypted - Context

**Gathered:** 2026-10-03
**Status:** Ready for planning

<domain>
## Phase Boundary

Scaffold repo, FastAPI daemon serving a browser client, and unencrypted WebSocket file transfer. Focuses on the core pipeline for transferring files between devices.

</domain>

<decisions>
## Implementation Decisions

### Client Serving
- **D-01:** Serve everything from FastAPI. Keep it simple and strictly zero-install. — **Reversibility:** reversible

### the agent's Discretion
Any unaddressed technical specifics (such as chunk handling nuances within WebSockets or HTML layout structure) will follow standard practices according to the spec, leaving the core routing to FastAPI and the data handling to standard WebSockets.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Foundational Spec
- `nearwire_spec.md` — Specifies the full architecture, unencrypted core goal, memory limits, and the initial feature set for phase 1.

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- None (Greenfield phase)

### Established Patterns
- Python FastAPI and WebSockets as specified by `nearwire_spec.md`.

### Integration Points
- Frontend client will tightly couple with the FastAPI WebSocket endpoint.

</code_context>

<specifics>
## Specific Ideas

No specific design requests — open to standard straightforward UI implementation for the transfer functionality.

</specifics>

<deferred>
## Deferred Ideas

None — discussion stayed within phase scope.

</deferred>

---

*Phase: 1-working-core-unencrypted*
*Context gathered: 2026-10-03*
