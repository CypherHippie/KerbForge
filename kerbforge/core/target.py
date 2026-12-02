from dataclasses import dataclass
from .config import TargetConfig

@dataclass(frozen=True, slots=True)
class Target:
    domain: str
    host: str
    port: int
    use_ssl: bool
    base_dn: str | None = None

    @classmethod
    def from_config(cls, config: TargetConfig) -> "Target":
        return cls(config.domain, config.domain_controller or config.domain,
                   config.ldap_port, config.use_ssl, config.base_dn)
