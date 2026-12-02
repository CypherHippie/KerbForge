from ldap3 import BASE
from ..core.exceptions import DiscoveryError

def discover_rootdse(connection) -> dict:
    attrs = ["defaultNamingContext", "rootDomainNamingContext",
             "configurationNamingContext", "schemaNamingContext",
             "dnsHostName", "supportedLDAPVersion", "supportedSASLMechanisms"]
    if not connection.search("", "(objectClass=*)", search_scope=BASE, attributes=attrs):
        raise DiscoveryError(f"RootDSE query failed: {connection.result}")
    if not connection.entries:
        raise DiscoveryError("RootDSE returned no entries")
    return connection.entries[0].entry_attributes_as_dict
