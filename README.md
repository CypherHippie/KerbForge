# KerbForge

**KerbForge** is a modular, read-only Active Directory security assessment and telemetry-triage framework for authorized labs and engagements.

This version expands the original project with a safe coercion-assessment package. It helps an operator document relevant AD protocol surfaces, check basic TCP reachability, normalize telemetry collected from approved sources, correlate suspicious event sequences, and test the correlation logic with synthetic data.


## Features

- Authenticated read-only LDAPS inventory.
- Real Windows Event Forwarding ingestion and live JSONL monitoring.
- Incremental SMB/RPC-to-LDAP event correlation.

- DNS SRV-based domain-controller discovery.
- LDAP RootDSE discovery and read-only object inventory.
- Read-only checks for RBCD and Shadow Credentials attribute presence.
- Protocol reference catalogue for MS-RPRN, MS-EFSR, MS-DFSNM, and LDAP.
- TCP reachability checks for common AD ports.
- JSONL import/export for externally collected events.
- Heuristic SMB/RPC-to-LDAP event correlation.
- Synthetic telemetry generator for testing.
- JSON reporting.

## Requirements

- Python 3.11 or newer
- Network access to DNS/LDAP services for directory assessment
- An authorized AD account for authenticated LDAP inventory (recommended)

## Install

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

### Linux / macOS

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

## Configure LDAP assessment

Copy `config.example.yaml` and set the domain, domain controller, and authentication mode. Supply the password through the environment variable named in the configuration; do not place passwords in the YAML file.

PowerShell example:

```powershell
$env:KERBFORGE_PASSWORD = Read-Host "AD audit password"
kerbforge --config .\config.example.yaml
```

Linux/macOS example:

```bash
read -s KERBFORGE_PASSWORD
export KERBFORGE_PASSWORD
kerbforge --config ./config.example.yaml
```

The LDAP module currently supports anonymous or simple bind. Use simple bind only over a protected channel and in accordance with your organization's policy. Kerberos/GSSAPI authentication is not implemented in this release.

## Coercion-surface review commands

Print the protocol review catalogue:

```bash
kerbforge-coercion catalog
```

Check basic TCP reachability on common AD ports:

```bash
kerbforge-coercion probe dc01.corp.example --timeout 2
```

This is a connectivity check only. It does not establish that a service is vulnerable, that an RPC interface is registered, or that a remote authentication-triggering method can be invoked.

Generate a synthetic SMB/RPC/LDAP sequence and run the correlation logic:

```bash
kerbforge-coercion simulate
```

Correlate telemetry exported by an approved EDR/SIEM or Windows event-collection process. Input must be JSON Lines with one event per line:

```json
{"source":"10.10.20.15","destination":"10.10.20.5","protocol":"SMB","timestamp":"2026-12-01T10:00:00Z","details":"4624 network logon"}
{"source":"10.10.20.15","destination":"10.10.20.5","protocol":"LDAP","timestamp":"2026-12-01T10:00:12Z","details":"Directory bind observed"}
```

Then run:

```bash
kerbforge-coercion correlate ./events.jsonl --window 120 --output ./correlation.json
```

Correlation is heuristic. A temporal SMB/RPC-to-LDAP sequence is a triage lead, not proof of coercion, NTLM relay, exploitation, or CVE-2026-70229.


## Real-time monitoring with Windows Event Forwarding (v0.5)

KerbForge can follow a JSONL stream populated from the Windows Event Collector's
local `ForwardedEvents` channel. This is real Windows telemetry, not generated
simulation data. WEF transports events from the domain controller to a collector;
KerbForge reads and correlates them. The PowerShell collector does not initiate
coercion or access authentication secrets.

### 1. Configure Windows Event Forwarding

On the designated Windows Event Collector, run an elevated PowerShell prompt:

```powershell
wecutil qc /q
Set-Service Wecsvc -StartupType Automatic
Start-Service Wecsvc
```

Create a WEF subscription using Group Policy or `wecutil` and configure the
Domain Controller computer accounts as event sources. Forward at least the
Security and Directory Service channels. For useful triage, include successful
and failed logons (4624/4625), network logons and share access (5140/5145),
Directory Service changes (5136/5137/5141), directory access auditing (4662),
and LDAP interface diagnostics (2887/2888/2889) where enabled. Event availability
depends on audit policy and the relevant diagnostic logging settings. Avoid
enabling verbose diagnostic logging broadly on production systems.

### 2. Start the WEF-to-JSONL collector

On the collector, from the KerbForge project directory:

```powershell
.\scripts\Collect-KerbForgeWEF.ps1 `
  -OutputPath .\telemetry\kerbforge-wef.jsonl `
  -CheckpointPath .\telemetry\wef-record-id.txt `
  -PollSeconds 2
```

The script reads new records from `ForwardedEvents`, appends one JSON object per
line, and saves a record-ID checkpoint. Use `-ReplayExisting` on first start if
you intentionally want to process the existing ForwardedEvents history. Protect
the output and checkpoint files because event messages can contain usernames,
computer names, IP addresses and directory metadata.

### 3. Start KerbForge's live monitor

In a second PowerShell window on the same collector:

```powershell
kerbforge-live monitor .\telemetry\kerbforge-wef.jsonl `
  --window 120 `
  --poll 1 `
  --output .\telemetry\kerbforge-alerts.jsonl
```

The monitor follows newly appended events and writes each correlation lead to
stdout and the alerts JSONL file. Press Ctrl+C to stop. Add `--from-start` to
process existing JSONL records instead of starting at the current end of file.

To process a static export instead:

```powershell
kerbforge-live events .\telemetry\kerbforge-wef.jsonl `
  --window 120 `
  --output .\telemetry\triage-report.json
```

### 4. Understand the alert semantics

The current correlation rule flags SMB or RPC activity followed by LDAP activity
within the configured time window. It is a triage heuristic, not proof of a
coercion request, NTLM relay, exploitation, or CVE-2026-70229. Event collection
quality depends on WEF subscription scope, audit policy, channel configuration,
clock synchronization, and retention. The monitor currently polls the local
JSONL file; it is not a SIEM, durable message queue, or guaranteed lossless
stream processor.

## Output

- `kerbforge-report.json`: directory assessment results.
- Optional JSON output from `kerbforge-coercion` commands.
- Optional JSONL event files supplied by the operator.

Reports can contain internal hostnames, account names, and directory metadata. Store them as sensitive assessment artifacts and restrict access accordingly.

## Testing and linting

```bash
python -m pytest -q
ruff check .
```

A quick syntax check is also available:

```bash
python -m compileall -q kerbforge
```

## Project structure

```text
KerbForge/
├── config.example.yaml
├── pyproject.toml
├── README.md
├── kerbforge/
│   ├── core/                 # Configuration, target, LDAP session, exceptions
│   ├── discovery/            # Domain controller and LDAP discovery/inventory
│   ├── authentication/       # Credential handling and auth placeholders
│   ├── protocols/            # LDAP/SMB protocol notes and checks
│   ├── assessment/           # Read-only AD security checks
│   ├── coercion/              # Catalogue, TCP probe, telemetry, simulation
│   ├── reporting/             # JSON reports and logging
│   └── main.py               # Directory assessment CLI
└── tests/
```

## Operational recommendations

1. Run only against domains and systems covered by written authorization.
2. Start with a dedicated, least-privileged audit account.
3. Validate findings with the domain owner and relevant Windows event evidence.
4. Review LDAP signing and channel-binding policy and apply the vendor security update relevant to the affected Windows build.
5. Disable or restrict unnecessary services such as Print Spooler on systems where they are not required.
6. Restrict SMB/RPC/LDAP access to approved network segments and management hosts.
7. Preserve timestamps, source systems, and original event identifiers when importing telemetry.

## Disclaimer

KerbForge is an assessment aid, not a vulnerability scanner certification or a guarantee of exploitability. Confirm all findings in a controlled environment and follow the applicable vendor guidance for CVE-2026-70229.

## CVE-2026-70229: live, non-destructive lab assessment (v0.2)

KerbForge v0.3 adds a real target assessment command. It performs TCP reachability checks for common AD services and reads LDAP RootDSE metadata. It can also compare a Windows host's OS build/UBR against published fixed-build thresholds using an inventory collected locally on the target DC.

This is a **patch/exposure assessment**, not an exploitability proof. It does not send crafted LDAP/SASL records, trigger machine-account authentication, capture or relay NTLM, invoke coercion RPC methods, or modify AD objects.

### 1. Collect Windows build evidence on the DC

Copy `scripts/Collect-KerbForgeInventory.ps1` to the domain controller. Run it in an elevated PowerShell session on that server:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Collect-KerbForgeInventory.ps1 -OutputPath .\dc01-inventory.json
```

The script reads the OS caption/version/build/UBR, NTDS service state, and installed hotfix list. It makes no changes. Transfer the resulting JSON to the machine running KerbForge using your approved administrative process.

### 2. Install and run the live assessment

```powershell
python -m pip install -e ".[dev]"
kerbforge-cve70229 dc01.corp.example --inventory .\dc01-inventory.json --output .\dc01-cve-2026-70229.json
```

Without a local inventory file, KerbForge still checks service reachability and attempts a read-only LDAP RootDSE query:

```powershell
kerbforge-cve70229 dc01.corp.example
```

The command checks LDAP/LDAPS (389/636), Global Catalog (3268/3269), SMB (445), RPC Endpoint Mapper (135), and AD Web Services (9389). RootDSE is queried anonymously; if anonymous RootDSE reads are restricted, the report records that result rather than attempting credentialed authentication.

### 3. Interpret build results

- `POTENTIALLY_UNPATCHED`: the collected UBR is below the configured fixed threshold.
- `PATCHED_BASELINE_OR_LATER`: the collected UBR meets or exceeds the configured threshold.
- `UNKNOWN_BUILD`: no threshold is configured for that OS build.
- `INSUFFICIENT_EVIDENCE`: the inventory is missing required version fields.

The report also includes whether the NTDS service was found/running. A build match is evidence of patch level, not proof that a particular exploit path succeeds or fails. Confirm the installed cumulative update, reboot state, and applicability with Microsoft Update/WSUS and the official MSRC advisory.

### 4. Limitations

The live network portion is intentionally non-invasive. An open RPC/SMB port does not establish that a coercion interface is registered or callable. RootDSE does not expose the vulnerable authorization behavior. To validate detection logic, continue using the telemetry correlation and simulation modules; to validate patch status, use the build inventory. Do not describe either result as a successful or failed exploit test.

Official advisory: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-70229


## v0.4: live authenticated collection (read-only)

KerbForge v0.4 adds live LDAPS inventory and ingestion of real Windows Event Log exports. It does not use synthetic events for these workflows.

### Authenticated LDAP collection

Use a dedicated least-privileged audit account and LDAPS with a trusted certificate:

```powershell
kerbforge-live ldap dc01.corp.example --user auditor@corp.example --output ldap-inventory.json
```

The CLI prompts for the password. Alternatively, `KERBFORGE_LDAP_PASSWORD` can be supplied through a controlled secret-management mechanism. The collector requires LDAPS and validates the server certificate by default. `--skip-cert-validation` is for isolated disposable labs only. LDAP operations are read-only.

### Collect real Windows events

Run on the domain controller in an elevated PowerShell session (or an account with the necessary event-log read permissions):

```powershell
.\scripts\Collect-KerbForgeEvents.ps1 -Hours 24 -OutputPath .\kerbforge-events.json
```

Transfer the JSON file to the KerbForge workstation and correlate it:

```powershell
kerbforge-live events .\kerbforge-events.json --window 120 --output .\event-triage.json
```

The collector exports actual events from Security, Directory Service, and RPC Operational logs where available. Event interpretation is conservative: generic logon events are not automatically labelled SMB, and temporal correlation is only a triage lead. Missing audit policy, disabled channels, retention, and permissions can all affect coverage.

### Security boundary

This release supports authenticated read-only directory inventory and real event-log ingestion. It intentionally does not implement coercion triggers, NTLM capture/relay, LDAP signing bypasses, or directory writes. CVE status is based on patch/build evidence and should be verified against Microsoft's current advisory; a port response or event sequence is not an exploit test.
