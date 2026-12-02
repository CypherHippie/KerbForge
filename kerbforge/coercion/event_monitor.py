"""Normalize externally collected telemetry; this module does not sniff traffic."""
from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Iterable

from .interface import CoercionEvent


class EventMonitor:
    """In-memory event collection and JSONL import/export."""
    def __init__(self) -> None:
        self.events: list[CoercionEvent] = []

    def add(self, event: CoercionEvent) -> None:
        self.events.append(event)

    def extend(self, events: Iterable[CoercionEvent]) -> None:
        self.events.extend(events)

    def export(self) -> list[dict]:
        return [asdict(event) if is_dataclass(event) else dict(event) for event in self.events]

    def load_jsonl(self, path: str | Path) -> int:
        """Load normalized event records from a JSON Lines file."""
        loaded: list[CoercionEvent] = []
        for line_no, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                item = json.loads(line)
                loaded.append(CoercionEvent(
                    source=str(item["source"]),
                    destination=(str(item["destination"]) if item.get("destination") else None),
                    protocol=str(item["protocol"]).upper(),
                    timestamp=str(item["timestamp"]),
                    details=str(item.get("details", "")),
                ))
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                raise ValueError(f"Invalid event at {path}:{line_no}: {exc}") from exc
        self.extend(loaded)
        return len(loaded)

    def write_jsonl(self, path: str | Path) -> None:
        lines = [json.dumps(item, sort_keys=True) for item in self.export()]
        Path(path).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
