"""Read-only LDAP protocol helpers."""
from ldap3 import BASE

def read_rootdse(connection) -> dict:
    connection.search("", "(objectClass=*)", search_scope=BASE,
                      attributes=["*"])
    return connection.entries[0].entry_attributes_as_dict if connection.entries else {}
