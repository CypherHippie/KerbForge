from ldap3 import SUBTREE

ATTRIBUTE = "msDS-KeyCredentialLink"

def audit_shadow_credentials(connection, base_dn: str, limit: int = 500) -> list[dict]:
    """Find objects with KeyCredentialLink values; does not add/remove credentials."""
    connection.search(base_dn, f"({ATTRIBUTE}=*)", search_scope=SUBTREE,
                      attributes=["distinguishedName", "sAMAccountName", ATTRIBUTE],
                      size_limit=limit)
    findings = []
    for entry in connection.entries:
        findings.append({
            "check": "key_credential_link_present",
            "severity": "review",
            "object": str(entry.entry_dn),
            "evidence": "KeyCredentialLink is populated; verify each key's owner and lifecycle."
        })
    return findings
