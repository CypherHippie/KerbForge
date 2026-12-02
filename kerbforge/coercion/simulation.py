"""Generate synthetic telemetry to test correlation and reporting logic."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .interface import CoercionEvent


def sample_events(base_time: datetime | None = None) -> list[CoercionEvent]:
    """Return a harmless, synthetic SMB -> RPC -> LDAP event sequence."""
    start = base_time or datetime.now(timezone.utc)
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    host = "10.10.20.15"
    dc = "10.10.20.5"
    return [
        CoercionEvent(host, dc, "SMB", start.isoformat(), "SIMULATED: machine authentication telemetry"),
        CoercionEvent(host, dc, "RPC", (start + timedelta(seconds=4)).isoformat(), "SIMULATED: RPC activity observed"),
        CoercionEvent(host, dc, "LDAP", (start + timedelta(seconds=9)).isoformat(), "SIMULATED: LDAP bind telemetry"),
    ]
