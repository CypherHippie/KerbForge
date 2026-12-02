from abc import ABC, abstractmethod
from dataclasses import dataclass

@dataclass(frozen=True, slots=True)
class CoercionEvent:
    source: str
    destination: str | None
    protocol: str
    timestamp: str
    details: str = ""

class CoercionProvider(ABC):
    """Safe extension point. v0.1 providers observe/simulate; no coercion execution."""
    @abstractmethod
    def describe(self) -> str:
        raise NotImplementedError
