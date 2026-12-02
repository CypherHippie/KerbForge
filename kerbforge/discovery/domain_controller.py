from __future__ import annotations
import dns.resolver
from ..core.exceptions import DiscoveryError

def discover_domain_controllers(domain: str) -> list[dict]:
    """Resolve AD LDAP SRV records; returns host and port, not credentials."""
    try:
        answers = dns.resolver.resolve(f"_ldap._tcp.dc._msdcs.{domain}", "SRV")
        records = []
        for answer in answers:
            records.append({"priority": int(answer.priority),
                            "weight": int(answer.weight),
                            "port": int(answer.port),
                            "host": str(answer.target).rstrip(".")})
        return sorted(records, key=lambda x: (x["priority"], -x["weight"]))
    except Exception as exc:
        raise DiscoveryError(f"DC SRV lookup failed for {domain}: {exc}") from exc
