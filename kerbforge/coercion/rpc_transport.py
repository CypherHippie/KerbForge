"""RPC transport capability placeholder; intentionally does not invoke coercion methods."""
from dataclasses import dataclass

@dataclass(frozen=True)
class RPCTransportProfile:
    host: str
    port: int = 135
    timeout: int = 5

    def describe(self) -> dict:
        return {"host": self.host, "port": self.port, "timeout": self.timeout,
                "operation": "passive-capability-planning-only"}
