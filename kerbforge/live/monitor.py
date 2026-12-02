"""Follow a JSONL stream exported from Windows Event Forwarding."""
from __future__ import annotations
import json
import time
from collections import deque
from pathlib import Path
from typing import Callable

from kerbforge.coercion.correlation import correlate_events
from .windows_events import normalize_windows_event


def follow_event_stream(path: str | Path, *, window_seconds: int = 120,
                        poll_seconds: float = 1.0, from_start: bool = False,
                        stop_after: int | None = None,
                        on_finding: Callable[[dict], None] | None = None) -> int:
    """Follow appended JSONL events and emit newly observed SMB/RPC->LDAP leads.

    The input is expected to be produced by the bundled WEF collector. This
    function does not connect to endpoints or collect credentials.
    """
    if not 0.2 <= poll_seconds <= 60:
        raise ValueError("poll_seconds must be between 0.2 and 60")
    if stop_after is not None and stop_after < 1:
        raise ValueError("stop_after must be >= 1")
    source_path = Path(path)
    source_path.parent.mkdir(parents=True, exist_ok=True)
    recent: deque[dict] = deque(maxlen=5000)
    emitted: set[tuple] = set()
    processed = 0
    with source_path.open("a+", encoding="utf-8") as handle:
        if not from_start:
            handle.seek(0, 2)
        else:
            handle.seek(0)
        while True:
            line = handle.readline()
            if not line:
                time.sleep(poll_seconds)
                continue
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
                event = normalize_windows_event(raw)
                if not event.get("timestamp"):
                    continue
                recent.append(event)
                processed += 1
                findings = correlate_events(list(recent), window_seconds)
                for finding in findings:
                    second = finding["second_event"]
                    key = (second.get("computer"), second.get("record_id"),
                           second.get("timestamp"), finding["first_event"].get("record_id"))
                    if key in emitted:
                        continue
                    emitted.add(key)
                    if on_finding:
                        on_finding(finding)
                if stop_after is not None and processed >= stop_after:
                    return processed
            except (json.JSONDecodeError, ValueError, KeyError) as exc:
                if on_finding:
                    on_finding({"type": "COLLECTOR_INPUT_ERROR", "error": str(exc),
                                "line": line.rstrip()[:500]})
