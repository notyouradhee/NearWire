---
phase: 01-working-core-unencrypted
plan: 02
type: execute
wave: 2
depends_on: [01-01]
files_modified:
  - backend/cli.py
  - backend/core/netinfo.py
autonomous: true
requirements: [REQ-working-core]

estimate:
  tokens: 12000
  raw_tokens: 12000
  tasks: 3
  confidence: high

must_haves:
  truths:
    - User can run the application via CLI
    - Server binds only to private RFC 1918 networks by default
    - User sees a QR code in the terminal to easily open the client on mobile
  artifacts:
    - backend/cli.py
    - backend/core/netinfo.py
  key_links:
    - CLI starts the FastAPI app with Uvicorn
---

<objective>
Build the CLI entrypoint, network interface detection, and QR code generation for Phase 1.
Purpose: Allow users to easily start the daemon, discover their LAN IP, and scan a QR code.
Output: A CLI that prints a terminal QR code and starts the file transfer daemon on a safe private IP.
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

<task type="auto">
  <name>Network Interface Detection (RFC 1918)</name>
  <files>backend/core/netinfo.py, backend/tests/test_netinfo.py</files>
  <action>
    Implement logic to find the local machine's active RFC 1918 private IPv4 address (e.g. 192.168.x.x, 10.x.x.x, 172.16.x.x).
    Do not bind to 0.0.0.0 for security reasons (bind to the specific LAN interface).
  </action>
  <verify><automated>pytest backend/tests/test_netinfo.py -x</automated></verify>
  <done>Netinfo module reliably returns a local private IP address or None if not found.</done>
</task>

<task type="auto">
  <name>CLI Entrypoint and Server Startup</name>
  <files>backend/cli.py</files>
  <action>
    Implement `nearwire/cli.py` (or `backend/cli.py`) to parse arguments (e.g. `--port`).
    Use the netinfo module to get the bind address.
    Start the FastAPI app from `backend/main.py` programmatically using Uvicorn on that address.
  </action>
  <verify><automated>python -c "import backend.cli"</automated></verify>
  <done>The CLI module can be invoked to start the Uvicorn server on the correct host/port.</done>
</task>

<task type="auto">
  <name>Terminal QR Code Generation</name>
  <files>backend/cli.py</files>
  <action>
    Add `segno` (or `qrcode`) to requirements.
    In the CLI startup routine, before starting Uvicorn, generate a QR code pointing to `http://<ip>:<port>/`.
    Print this QR code to the terminal so the user can scan it with their phone.
  </action>
  <verify><automated>python -m backend.cli --help</automated></verify>
  <done>A QR code is printed to standard output when the server starts.</done>
</task>

</tasks>

<threat_model>
## Trust Boundaries
| Boundary | Description |
|----------|-------------|
| Network Layer | Binding to network interfaces |

## STRIDE Threat Register
| Threat ID | Category | Component | Severity | Disposition | Mitigation Plan |
|-----------|----------|-----------|----------|-------------|-----------------|
| T-01-03 | Information Disclosure | netinfo.py | low | mitigate | Only bind to private RFC1918 IPs, protecting from public exposure |
| T-01-SC | Tampering | pip installs | high | mitigate | package-legitimacy gate + blocking human checkpoint for [ASSUMED]/[SUS] |
</threat_model>

<verification>
Run the CLI, see the QR code in terminal, verify the Uvicorn server is bound to the private IP (not 0.0.0.0).
</verification>

<success_criteria>
CLI starts the daemon on a safe IP and provides a QR code for mobile onboarding.
</success_criteria>

<output>
Create `.planning/phases/01-working-core-unencrypted/01-02-SUMMARY.md` when done
</output>
