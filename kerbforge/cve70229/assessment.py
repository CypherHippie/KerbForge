"""Live, non-destructive CVE-2026-70229 exposure assessment.

This module gathers TCP reachability and LDAP RootDSE metadata, then optionally
compares a locally collected Windows build inventory against published fixed
build thresholds. It does not send exploit payloads or modify directory data.
"""
from __future__ import annotations

import json
import socket
import ssl
from pathlib import Path
from typing import Any

# Fixed build thresholds from the Microsoft security-update advisory metadata.
# Windows Server 2025 and Windows 11 24H2 share build 26100, so ProductName is
# used to distinguish their servicing baselines.
FIXED_BUILDS: dict[str, int] = {
    "6.2.9200": 26434,       # Windows Server 2012
    "6.3.9600": 23470,       # Windows Server 2012 R2
    "10.0.14393": 9612,     # Server 2016 / Windows 10 1607
    "10.0.17763": 9376,     # Server 2019 / Windows 10 1809
    "10.0.19044": 7807,     # Windows 10 21H2
    "10.0.19045": 7807,     # Windows 10 22H2
    "10.0.20348": 5761,     # Windows Server 2022
    "10.0.22631": 7652,     # Windows 11 23H2
    "10.0.26100": 9711,     # Windows 11 24H2 (Server 2025 override below)
    "10.0.26200": 9711,     # Windows 11 25H2
    "10.0.26300": 9711,     # Windows 11 26H2
    "10.0.28000": 3231,     # Windows 11 26H1
}
SERVER_2025_FIXED_UBR = 33650

AD_PORTS = {
    389: "LDAP",
    636: "LDAPS",
    3268: "Global Catalog LDAP",
    3269: "Global Catalog LDAPS",
    445: "SMB",
    135: "RPC Endpoint Mapper",
    9389: "Active Directory Web Services",
}


def _tcp_check(host: str, port: int, timeout: float) -> dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"port": port, "service": AD_PORTS.get(port, "Unknown"),
                    "reachable": True, "error": None}
    except OSError as exc:
        return {"port": port, "service": AD_PORTS.get(port, "Unknown"),
                "reachable": False, "error": str(exc)}


def _ldap_rootdse(host: str, port: int, use_ssl: bool, timeout: float) -> dict[str, Any]:
    """Read RootDSE only. ldap3 is imported lazily so offline checks still work."""
    try:
        from ldap3 import BASE, NONE, Connection, Server
        from ldap3.core.exceptions import LDAPException
    except ImportError:
        return {"queried": False, "error": "ldap3 is not installed; run pip install -e ."}

    server = Server(host, port=port, use_ssl=use_ssl, get_info=NONE,
                    connect_timeout=timeout)
    conn = Connection(server, auto_bind=False, receive_timeout=timeout,
                      raise_exceptions=True)
    attributes = [
        "dnsHostName", "defaultNamingContext", "rootDomainNamingContext",
        "configurationNamingContext", "schemaNamingContext", "dsServiceName",
        "supportedLDAPVersion", "supportedSASLMechanisms",
    ]
    try:
        conn.open()
        conn.bind()  # anonymous RootDSE read; no directory modifications
        ok = conn.search(search_base="", search_filter="(objectClass=*)",
                         search_scope=BASE, attributes=attributes)
        if not ok or not conn.entries:
            return {"queried": True, "success": False,
                    "error": "RootDSE search returned no entries"}
        entry = conn.entries[0]
        data: dict[str, Any] = {}
        for name in attributes:
            try:
                value = entry[name].value
                if value is not None:
                    data[name] = value
            except (KeyError, AttributeError):
                continue
        return {"queried": True, "success": True, "attributes": data}
    except (LDAPException, OSError, ssl.SSLError) as exc:
        return {"queried": True, "success": False, "error": str(exc)}
    finally:
        try:
            conn.unbind()
        except Exception:
            pass


def load_inventory(path: str | Path) -> dict[str, Any]:
    """Load JSON produced by scripts/Collect-KerbForgeInventory.ps1."""
    raw = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        raise ValueError("Inventory JSON must contain one JSON object")
    return raw


def evaluate_build(inventory: dict[str, Any]) -> dict[str, Any]:
    """Compare OS version + UBR to the published fixed build threshold."""
    version = str(inventory.get("Version", "")).strip()
    build_number = str(inventory.get("BuildNumber", "")).strip()
    ubr_value = inventory.get("UBR")
    product = str(inventory.get("ProductName") or inventory.get("Caption") or "")
    is_dc = inventory.get("IsDomainController")

    if not version or not build_number or ubr_value is None:
        return {"status": "INSUFFICIENT_EVIDENCE",
                "reason": "Inventory must include Version, BuildNumber and UBR."}
    try:
        ubr = int(ubr_value)
        major_minor = ".".join(version.split(".")[:2])
        key = f"{major_minor}.{build_number}"
        fixed_ubr = (SERVER_2025_FIXED_UBR
                     if "server 2025" in product.lower() and key == "10.0.26100"
                     else FIXED_BUILDS.get(key))
    except (TypeError, ValueError):
        return {"status": "INSUFFICIENT_EVIDENCE", "reason": "Invalid build values."}

    if fixed_ubr is None:
        return {"status": "UNKNOWN_BUILD", "version": version,
                "build_number": build_number, "ubr": ubr,
                "product_name": product,
                "reason": "No fixed-build threshold is configured for this OS build."}

    status = "PATCHED_BASELINE_OR_LATER" if ubr >= fixed_ubr else "POTENTIALLY_UNPATCHED"
    return {
        "status": status,
        "product_name": product,
        "version": version,
        "build_number": build_number,
        "ubr": ubr,
        "current_build": f"{build_number}.{ubr}",
        "minimum_fixed_ubr": fixed_ubr,
        "is_domain_controller": is_dc,
        "ntds_service_state": inventory.get("NtdsServiceState"),
        "installed_hotfixes": inventory.get("InstalledHotfixes", []),
        "interpretation": (
            "Build meets or exceeds the published fixed baseline; verify the "
            "installed cumulative update and reboot state with Windows Update/WSUS."
            if status == "PATCHED_BASELINE_OR_LATER" else
            "Build is below the published fixed baseline. Treat as potentially "
            "affected and validate/apply the applicable Microsoft update."
        ),
    }


def assess_target(host: str, *, timeout: float = 2.0,
                  inventory: dict[str, Any] | None = None,
                  ldap_port: int = 389, ldaps_port: int = 636) -> dict[str, Any]:
    """Perform live TCP checks and a read-only RootDSE query."""
    if not host or not host.strip():
        raise ValueError("host must not be empty")
    if not 0.1 <= timeout <= 30:
        raise ValueError("timeout must be between 0.1 and 30 seconds")

    ports = sorted(set([135, 445, 9389, ldap_port, ldaps_port, 3268, 3269]))
    port_results = [_tcp_check(host, port, timeout) for port in ports]
    ldap_result = _ldap_rootdse(host, ldap_port, False, timeout)
    ldaps_result = _ldap_rootdse(host, ldaps_port, True, timeout)

    report: dict[str, Any] = {
        "tool": "KerbForge",
        "assessment": "CVE-2026-70229 non-destructive exposure review",
        "target": host,
        "scope": "TCP reachability and read-only LDAP RootDSE; no exploit traffic",
        "ports": port_results,
        "ldap_rootdse": ldap_result,
        "ldaps_rootdse": ldaps_result,
        "build_assessment": evaluate_build(inventory) if inventory else {
            "status": "NOT_ASSESSED",
            "reason": "Supply the DC's PowerShell inventory JSON to assess patch baseline."
        },
        "limitations": [
            "Port reachability does not prove that an RPC method is enabled or coercible.",
            "RootDSE metadata does not prove or disprove CVE exploitability.",
            "Build comparison is patch-evidence triage, not an exploit validation.",
            "A patched build should be confirmed against the authoritative update history."
        ],
    }
    return report
