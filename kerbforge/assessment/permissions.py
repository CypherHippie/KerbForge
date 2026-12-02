from ldap3 import BASE

def assess_directory_read_access(connection, base_dn: str) -> dict:
    ok = connection.search(base_dn, "(objectClass=*)", search_scope=BASE,
                           attributes=["distinguishedName"])
    return {"check": "directory_read_access",
            "status": "pass" if ok and connection.entries else "review",
            "base_dn": base_dn,
            "message": "Base DN is readable." if ok and connection.entries
                       else f"Could not read base DN: {connection.result}"}
