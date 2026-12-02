import json
from pathlib import Path
import pytest
from kerbforge.live.windows_events import load_windows_events

def test_windows_event_normalization(tmp_path: Path):
    source=tmp_path/"events.json"
    source.write_text(json.dumps([
      {"TimeCreated":"2026-12-01T10:00:00Z","EventId":5140,"Provider":"Microsoft-Windows-Security-Auditing",
       "Channel":"Security","Computer":"dc01","RecordId":1,"EventData":{"IpAddress":"10.0.0.9"}},
      {"TimeCreated":"2026-12-01T10:00:20Z","EventId":5136,"Provider":"Microsoft-Windows-Security-Auditing",
       "Channel":"Directory Service","Computer":"dc01","RecordId":2,"EventData":{"IpAddress":"10.0.0.9"}}
    ]))
    events=load_windows_events(source)
    assert [e["protocol"] for e in events] == ["SMB", "LDAP"]
    assert events[0]["source"] == "10.0.0.9"

def test_requires_ldaps():
    from kerbforge.live.ldap_collector import collect_ldap_inventory
    with pytest.raises(ValueError):
        collect_ldap_inventory("dc", "user", "pass", use_ssl=False)
