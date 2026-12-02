import json
from pathlib import Path
from kerbforge.live.windows_events import load_windows_events
from kerbforge.live.monitor import follow_event_stream

def test_jsonl_event_loading(tmp_path: Path):
    f = tmp_path / "events.jsonl"
    rows = [
      {"TimeCreated":"2026-12-01T10:00:00Z","EventId":5140,"Provider":"Security-Auditing","Channel":"Security","Computer":"dc01","RecordId":1,"EventData":{"IpAddress":"10.0.0.8"}},
      {"TimeCreated":"2026-12-01T10:00:10Z","EventId":5136,"Provider":"Security-Auditing","Channel":"Security","Computer":"dc01","RecordId":2,"EventData":{"IpAddress":"10.0.0.8"}}
    ]
    f.write_text("\n".join(json.dumps(x) for x in rows), encoding="utf-8")
    events = load_windows_events(f)
    assert len(events) == 2
    assert events[0]["protocol"] == "SMB"
    assert events[1]["protocol"] == "LDAP"

def test_follow_stream_from_start_emits_correlation(tmp_path: Path):
    f = tmp_path / "events.jsonl"
    rows = [
      {"TimeCreated":"2026-12-01T10:00:00Z","EventId":5140,"Provider":"Security-Auditing","Channel":"Security","Computer":"dc01","RecordId":1,"EventData":{"IpAddress":"10.0.0.8"}},
      {"TimeCreated":"2026-12-01T10:00:10Z","EventId":5136,"Provider":"Security-Auditing","Channel":"Security","Computer":"dc01","RecordId":2,"EventData":{"IpAddress":"10.0.0.8"}}
    ]
    f.write_text("\n".join(json.dumps(x) for x in rows) + "\n", encoding="utf-8")
    seen = []
    count = follow_event_stream(f, from_start=True, stop_after=2, on_finding=seen.append)
    assert count == 2
    assert any(x.get("type") == "SMB_RPC_THEN_LDAP_ACTIVITY" for x in seen)
