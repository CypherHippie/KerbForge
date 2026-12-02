from __future__ import annotations
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import yaml
from .exceptions import ConfigurationError

def coerce_bool(value: Any) -> bool:
    """Convert common config/CLI representations to bool; reject ambiguity."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "on", "enabled"}:
            return True
        if normalized in {"0", "false", "no", "off", "disabled"}:
            return False
    raise ConfigurationError(f"Cannot coerce {value!r} to bool")

def coerce_int(value: Any, *, minimum: int, maximum: int, name: str) -> int:
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(f"{name} must be an integer") from exc
    if not minimum <= result <= maximum:
        raise ConfigurationError(f"{name} must be between {minimum} and {maximum}")
    return result

@dataclass(slots=True)
class TargetConfig:
    domain: str
    domain_controller: str | None = None
    ldap_port: int = 389
    use_ssl: bool = False
    connect_timeout: int = 5
    receive_timeout: int = 10
    base_dn: str | None = None

@dataclass(slots=True)
class AuthenticationConfig:
    mode: str = "simple"
    username: str | None = None
    password_env: str = "KERBFORGE_PASSWORD"

@dataclass(slots=True)
class AssessmentConfig:
    inventory_limit: int = 500
    include_users: bool = True
    include_computers: bool = True
    check_rbcd: bool = True
    check_shadow_credentials: bool = True

@dataclass(slots=True)
class ReportingConfig:
    output: str = "kerbforge-report.json"
    log_level: str = "INFO"

@dataclass(slots=True)
class AppConfig:
    target: TargetConfig
    authentication: AuthenticationConfig = field(default_factory=AuthenticationConfig)
    assessment: AssessmentConfig = field(default_factory=AssessmentConfig)
    reporting: ReportingConfig = field(default_factory=ReportingConfig)

    @classmethod
    def from_file(cls, path: str | Path) -> "AppConfig":
        try:
            raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        except OSError as exc:
            raise ConfigurationError(f"Cannot read config file: {exc}") from exc
        except yaml.YAMLError as exc:
            raise ConfigurationError(f"Invalid YAML: {exc}") from exc
        try:
            t = raw["target"]
            a = raw.get("authentication", {})
            s = raw.get("assessment", {})
            r = raw.get("reporting", {})
            domain = str(t["domain"]).strip()
            if not domain:
                raise ValueError("target.domain cannot be empty")
            target = TargetConfig(
                domain=domain,
                domain_controller=(str(t["domain_controller"]).strip()
                                   if t.get("domain_controller") else None),
                ldap_port=coerce_int(t.get("ldap_port", 389), minimum=1, maximum=65535, name="ldap_port"),
                use_ssl=coerce_bool(t.get("use_ssl", False)),
                connect_timeout=coerce_int(t.get("connect_timeout", 5), minimum=1, maximum=120, name="connect_timeout"),
                receive_timeout=coerce_int(t.get("receive_timeout", 10), minimum=1, maximum=300, name="receive_timeout"),
                base_dn=t.get("base_dn"),
            )
            auth = AuthenticationConfig(
                mode=str(a.get("mode", "simple")).lower(),
                username=a.get("username"),
                password_env=str(a.get("password_env", "KERBFORGE_PASSWORD")),
            )
            if auth.mode not in {"anonymous", "simple"}:
                raise ValueError("authentication.mode must be anonymous or simple in v0.1")
            assessment = AssessmentConfig(
                inventory_limit=coerce_int(s.get("inventory_limit", 500), minimum=1, maximum=10000, name="inventory_limit"),
                include_users=coerce_bool(s.get("include_users", True)),
                include_computers=coerce_bool(s.get("include_computers", True)),
                check_rbcd=coerce_bool(s.get("check_rbcd", True)),
                check_shadow_credentials=coerce_bool(s.get("check_shadow_credentials", True)),
            )
            reporting = ReportingConfig(
                output=str(r.get("output", "kerbforge-report.json")),
                log_level=str(r.get("log_level", "INFO")).upper(),
            )
            return cls(target, auth, assessment, reporting)
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigurationError(f"Invalid configuration: {exc}") from exc

    def password(self) -> str | None:
        return os.environ.get(self.authentication.password_env)
