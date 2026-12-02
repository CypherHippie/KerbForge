from datetime import datetime, timezone

from kerbforge.coercion.correlation import correlate_events
from kerbforge.coercion.protocol_catalog import list_protocols
from kerbforge.coercion.simulation import sample_events
from kerbforge.coercion.event_monitor import EventMonitor


def test_catalog_has_expected_protocols():
    names = {item["name"] for item in list_protocols()}
    assert "MS-RPRN / Print Spooler" in names
    assert "LDAP" in names


def test_simulated_sequence_correlates():
    events = EventMonitor()
    events.extend(sample_events(datetime(2026, 1, 1, tzinfo=timezone.utc)))
    findings = correlate_events(events.export())
    assert findings
    assert findings[0]["type"] == "SMB_RPC_THEN_LDAP_ACTIVITY"


def test_unrelated_protocols_do_not_correlate():
    events = [
        {"source": "a", "destination": "b", "protocol": "DNS", "timestamp": "2026-01-01T00:00:00Z"},
        {"source": "a", "destination": "b", "protocol": "LDAP", "timestamp": "2026-01-01T00:00:01Z"},
    ]
    assert correlate_events(events) == []
