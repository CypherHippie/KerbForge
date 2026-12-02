from ldap3 import SUBTREE

ATTRIBUTE = "msDS-AllowedToActOnBehalfOfOtherIdentity"

def audit_rbcd(connection, base_dn: str, limit: int = 500) -> list[dict]:
    """Find objects with a populated RBCD attribute; does not alter directory."""
    connection.search(base_dn, f"({ATTRIBUTE}=*)", search_scope=SUBTREE,
                      attributes=["distinguishedName", "sAMAccountName", ATTRIBUTE],
                      size_limit=limit)
    findings = []
    for entry in connection.entries:
        findings.append({
            "check": "rbcd_attribute_present",
            "severity": "review",
            "object": str(entry.entry_dn),
            "evidence": "RBCD attribute has a value; validate trustees and business need."
        })
    return findings
