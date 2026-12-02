from dataclasses import dataclass
import os
from ..core.exceptions import ConfigurationError

@dataclass(frozen=True, slots=True)
class CredentialReference:
    """Reference to a secret in the process environment; never serializes secret value."""
    username: str
    password_env: str

    def resolve(self) -> str:
        value = os.environ.get(self.password_env)
        if value is None:
            raise ConfigurationError(f"Missing environment variable: {self.password_env}")
        return value
