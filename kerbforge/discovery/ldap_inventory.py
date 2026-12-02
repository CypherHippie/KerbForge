from ldap3 import SUBTREE
from ..core.exceptions import DiscoveryError

def inventory_objects(connection, base_dn: str, *, include_users=True,
                      include_computers=True, limit=500) -> list[dict]:
    clauses = []
    if include_users:
        clauses.append("(&(objectCategory=person)(objectClass=user))")
    if include_computers:
        clauses.append("(objectCategory=computer)")
    if not clauses:
        return []
    search_filter = clauses[0] if len(clauses) == 1 else "(|" + "".join(clauses) + ")"
    attrs = ["distinguishedName", "sAMAccountName", "objectClass",
             "userAccountControl", "servicePrincipalName", "description"]
    ok = connection.search(base_dn, search_filter, search_scope=SUBTREE,
                           attributes=attrs, size_limit=limit)
    if not ok and connection.result.get("description") not in {"sizeLimitExceeded"}:
        raise DiscoveryError(f"LDAP inventory failed: {connection.result}")
    return [entry.entry_attributes_as_dict for entry in connection.entries]
