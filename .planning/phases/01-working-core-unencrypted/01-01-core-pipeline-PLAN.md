---
phase: 01-working-core-unencrypted
plan: 01
type: execute
wave: 1
depends_on: []
files_modified:
  - backend/main.py
  - frontend/index.html
  - backend/tests/test_transfer.py
autonomous: true
requirements: [REQ-working-core]

estimate:
  tokens: 15000
  raw_tokens: 15000
  tasks: 2
  confidence: high

must_haves:
  truths:
    - User can open the browser client from FastAPI
    - User can send a file from browser to server and server saves it
    - User can download a file from server to browser
  artifacts:
    - backend/main.py
    - frontend/index.html
  key_links:
    - WebSocket connection between browser and FastAPI
---

<objective>
Build the unencrypted core file transfer pipeline via WebSockets.
Purpose: Prove the zero-install architecture and baseline throughput.
Output: Working PC-to-Phone and Phone-to-PC file transfer.
</objective>

<execution_context>
@.agents/gsd-core/workflows/execute-plan.md
@.agents/gsd-core/templates/summary.md
</execution_context>

<context>
@.planning/PROJECT.md
@.planning/ROADMAP.md
@.planning/STATE.md
@.planning/phases/01-working-core-unencrypted/01-CONTEXT.md
</context>

<tasks>

<task type="tracer">
  <name>End-to-end unencrypted WebSocket connection</name>
  <files>backend/main.py, frontend/index.html, backend/tests/test_transfer.py</files>
  <action>
    Wire ONE entry point through every layer to the far end of the stack.
    Create a FastAPI app that serves frontend/index.html statically.
    Add a WebSocket endpoint `/ws/transfer` that receives raw bytes and saves to disk, and can send bytes.
    In index.html, connect a WebSocket to `/ws/transfer` and send a test string as bytes, logging the response.
    Per D-01: Serve everything from FastAPI. Keep it simple and strictly zero-install.
  </action>
  <verify><automated>pytest backend/tests/test_transfer.py -x</automated></verify>
  <done>The single happy path works end-to-end and is committed.</done>
</task>

<task type="auto">
  <name>Phone-to-PC File Upload</name>
  <files>backend/main.py, frontend/index.html</files>
  <action>
    Implement file upload from browser to server via WebSocket.
    In `index.html`, add a file input. Read the file as an ArrayBuffer and send via WebSocket in chunks (e.g., 64KB) to avoid large memory allocations on client.
    In `main.py`, receive the chunks and append to a file in a `/tmp/nearwire_uploads/` directory.
    Respect the 100MB daemon RSS constraint (no reading entire file into memory at once).
  </action>
  <verify><automated>pytest backend/tests/test_transfer.py -k upload -x</automated></verify>
  <done>Large files can be uploaded without crashing the server or exceeding memory constraints.</done>
</task>

<task type="auto">
  <name>PC-to-Phone File Download</name>
  <files>backend/main.py, frontend/index.html</files>
  <action>
    Implement file download from server to browser.
    In `main.py`, allow the client to request a file (e.g. by a simple ID or name). Serve the file over the WebSocket in chunks (e.g., 64KB).
    In `index.html`, receive chunks, construct a Blob or stream them, and trigger a download using a temporary `<a>` tag.
  </action>
  <verify><automated>pytest backend/tests/test_transfer.py -k download -x</automated></verify>
  <done>Files can be downloaded from the server to the browser client successfully.</done>
</task>

</tasks>

<threat_model>
## Trust Boundaries
| Boundary | Description |
|----------|-------------|
| Client -> Server | Untrusted input via WebSockets |

## STRIDE Threat Register
| Threat ID | Category | Component | Severity | Disposition | Mitigation Plan |
|-----------|----------|-----------|----------|-------------|-----------------|
| T-01-01 | Tampering | main.py | low | mitigate | Basic path traversal check for saved files |
| T-01-02 | Denial of Service | main.py | medium | mitigate | Enforce chunk-based processing to prevent OOM |
| T-01-SC | Tampering | pip installs | high | mitigate | package-legitimacy gate + blocking human checkpoint for [ASSUMED]/[SUS] |
</threat_model>

<verification>
Start FastAPI server, open browser, upload a test file, verify it exists on server disk.
Download the file back, verify hashes match.
</verification>

<success_criteria>
phone-to-PC and PC-to-phone transfer works; throughput measured.
</success_criteria>

<output>
Create `.planning/phases/01-working-core-unencrypted/01-01-SUMMARY.md` when done
</output>
