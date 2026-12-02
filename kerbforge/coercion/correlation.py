"""Heuristic correlation of externally collected authentication telemetry."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable


def _parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def correlate_events(events: Iterable[dict], window_seconds: int = 120) -> list[dict]:
    """Flag close-in-time SMB/RPC activity followed by LDAP activity.

    This is a triage heuristic, not proof of coercion, relay, exploitation,
    or CVE-2026-70229. Events must be supplied by the operator.
    """
    if not 1 <= int(window_seconds) <= 3600:
        raise ValueError("window_seconds must be between 1 and 3600")
    normalized = []
    for event in events:
        item = dict(event)
        item["_time"] = _parse_time(str(item["timestamp"]))
        item["protocol"] = str(item["protocol"]).upper()
        normalized.append(item)
    normalized.sort(key=lambda item: item["_time"])

    findings: list[dict] = []
    for index, first in enumerate(normalized):
        if first["protocol"] not in {"SMB", "RPC"}:
            continue
        for second in normalized[index + 1:]:
            delta = (second["_time"] - first["_time"]).total_seconds()
            if delta > window_seconds:
                break
            if second["protocol"] != "LDAP":
                continue
            same_host = bool(first.get("source")) and first.get("source") == second.get("source")
            findings.append({
                "type": "SMB_RPC_THEN_LDAP_ACTIVITY",
                "severity": "medium" if same_host else "low",
                "first_event": {k: v for k, v in first.items() if k != "_time"},
                "second_event": {k: v for k, v in second.items() if k != "_time"},
                "delta_seconds": round(delta, 2),
                "same_source": same_host,
                "interpretation": "Temporal sequence worth reviewing; not evidence by itself of coercion or relay.",
            })
    return findings
