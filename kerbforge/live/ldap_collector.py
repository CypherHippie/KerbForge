"""Authenticated, read-only LDAP inventory collection over LDAPS."""
from __future__ import annotations

from typing import Any
import ssl


def collect_ldap_inventory(host: str, username: str, password: str, *, port: int = 636,
                           use_ssl: bool = True, validate_cert: bool = True,
                           timeout: int = 8, computer_limit: int = 500) -> dict[str, Any]:
    if not use_ssl:
        raise ValueError("Authenticated collection requires LDAPS in this release")
    try:
        from ldap3 import ALL, BASE, SUBTREE, Connection, Server, Tls
    except ImportError as exc:
        raise RuntimeError("ldap3 is required; install KerbForge with: pip install -e .") from exc
    if not 1 <= computer_limit <= 5000:
        raise ValueError("computer_limit must be between 1 and 5000")
    tls = Tls(validate=ssl.CERT_REQUIRED if validate_cert else ssl.CERT_NONE)
    server = Server(host, port=port, use_ssl=True, tls=tls, get_info=ALL, connect_timeout=timeout)
    conn = Connection(server, user=username, password=password, auto_bind=True,
                      receive_timeout=timeout, read_only=True, raise_exceptions=True)
    try:
        conn.search("", "(objectClass=*)", search_scope=BASE,
                    attributes=["defaultNamingContext", "rootDomainNamingContext",
                                "configurationNamingContext", "dnsHostName", "dsServiceName",
                                "supportedLDAPVersion", "supportedSASLMechanisms"])
        if not conn.entries:
            raise RuntimeError("RootDSE query returned no entries")
        root = conn.entries[0]
        def values(entry, name):
            try:
                return entry[name].values
            except Exception:
                return []
        naming_context = str((values(root, "defaultNamingContext") or [""])[0])
        if not naming_context:
            raise RuntimeError("RootDSE did not provide defaultNamingContext")
        conn.search(naming_context, "(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
                    search_scope=SUBTREE, size_limit=computer_limit,
                    attributes=["distinguishedName", "sAMAccountName", "dNSHostName",
                                "operatingSystem", "operatingSystemVersion", "userAccountControl",
                                "lastLogonTimestamp"])
        computers=[]
        for entry in conn.entries:
            computers.append({name: values(entry, name) for name in
                ["distinguishedName", "sAMAccountName", "dNSHostName", "operatingSystem",
                 "operatingSystemVersion", "userAccountControl", "lastLogonTimestamp"]})
        return {"target": host, "transport": "LDAPS", "authenticated": True,
                "bind_identity": username, "default_naming_context": naming_context,
                "root_domain_naming_context": values(root, "rootDomainNamingContext"),
                "configuration_naming_context": values(root, "configurationNamingContext"),
                "dns_host_name": values(root, "dnsHostName"),
                "directory_service_name": values(root, "dsServiceName"),
                "supported_ldap_versions": values(root, "supportedLDAPVersion"),
                "supported_sasl_mechanisms": values(root, "supportedSASLMechanisms"),
                "computer_count_returned": len(computers), "computer_limit": computer_limit,
                "computers": computers,
                "limitations": ["Read-only LDAP inventory; no directory attributes are modified.",
                    "Computer results may be truncated at computer_limit.",
                    "This inventory does not prove CVE-2026-70229 exploitability."]}
    finally:
        conn.unbind()
