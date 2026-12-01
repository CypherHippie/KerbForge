# KerbForge

**KerbForge** is a modular, read-only Active Directory security assessment and telemetry-triage framework for authorized labs and engagements.

This version expands the original project with a safe coercion-assessment package. It helps an operator document relevant AD protocol surfaces, check basic TCP reachability, normalize telemetry collected from approved sources, correlate suspicious event sequences, and test the correlation logic with synthetic data.

## Important scope and safety boundary

The supplied LDAP Switcheroo proof of concept describes a chain that combines induced machine-account authentication, NTLM capture/relay, and an LDAP directory modification. KerbForge deliberately does **not** implement that chain. It does not:

- Trigger PetitPotam, PrinterBug, DFSN, EFSRPC, Print Spooler, or other remote authentication requests.
- Capture, store, forward, or relay NTLM challenge-response material.
- Perform LDAP SASL record manipulation or same-record bind/modify operations.
- Write `msDS-AllowedToActOnBehalfOfOtherIdentity` or `msDS-KeyCredentialLink`.
- Extract tickets, obtain hashes, or perform privilege escalation.

The added `probe` command only attempts TCP connections to common AD ports. It does not send protocol payloads, bind to RPC, enumerate RPC interfaces, authenticate, or call remote methods. A reachable port is not proof that a coercion method is available or exploitable.

## Features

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
│   ├── coercion/             # Catalogue, TCP probe, telemetry, simulation
│   ├── reporting/            # JSON reports and logging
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

## Current limitations

The current release has the following limitations:

- Kerberos/GSSAPI LDAP authentication is not implemented.
- RPC interface enumeration is not supported.
- Remote authentication coercion is not implemented.
- NTLM capture, relay, and credential extraction are outside project scope.
- Telemetry correlation relies on heuristic event relationships.
- Detection accuracy depends on the completeness and quality of imported events.
- TCP connectivity does not establish protocol-level vulnerability.

These limitations may change as the project evolves.