"""Normalize Windows Event Log records exported as JSON arrays or JSON Lines."""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any


def normalize_windows_event(item: dict[str, Any]) -> dict[str, Any]:
    event_id = int(item.get("EventId", item.get("EventID", 0)) or 0)
    provider = str(item.get("Provider", item.get("ProviderName", "")))
    channel = str(item.get("Channel", item.get("LogName", "")))
    data = item.get("EventData") or item.get("Properties") or {}
    if isinstance(data, list):
        data = {f"Data{i}": value for i, value in enumerate(data)}
    protocol = "OTHER"
    if event_id in {5140, 5145}:
        protocol = "SMB"
    elif "rpc" in provider.lower() or "rpc" in channel.lower():
        protocol = "RPC"
    elif event_id in {2887, 2888, 2889, 3039, 3040, 3041, 4662, 5136, 5137, 5141}:
        protocol = "LDAP"
    elif event_id in {4624, 4625, 4768, 4769, 4771, 4776}:
        protocol = "AUTH"

    source = (data.get("IpAddress") or data.get("ClientAddress") or
              data.get("ClientIP") or data.get("SourceAddress") or "")
    if source in {"-", "::1", "127.0.0.1"}:
        source = "localhost"
    timestamp = item.get("TimeCreated") or item.get("timestamp") or item.get("Timestamp")
    computer = item.get("Computer", item.get("MachineName", ""))
    return {
        "timestamp": timestamp, "source": str(source),
        "destination": str(computer), "protocol": protocol,
        "event_id": event_id, "provider": provider, "channel": channel,
        "computer": str(computer),
        "record_id": item.get("RecordId", item.get("EventRecordID")),
        "details": item.get("Message", item.get("RenderedDescription", "")),
        "event_data": data,
    }


def _load_items(path: str | Path) -> list[dict[str, Any]]:
    raw = Path(path).read_text(encoding="utf-8-sig").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError:
        items = []
        for line_number, line in enumerate(raw.splitlines(), 1):
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_number}: {exc}") from exc
            if not isinstance(value, dict):
                raise ValueError(f"Expected a JSON object on line {line_number}")
            items.append(value)
        return items


def load_windows_events(path: str | Path) -> list[dict[str, Any]]:
    return [normalize_windows_event(item) for item in _load_items(path)]
