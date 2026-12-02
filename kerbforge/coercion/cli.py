"""CLI for safe coercion-surface assessment and telemetry triage."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .capability_probe import probe_common_ad_ports
from .correlation import correlate_events
from .event_monitor import EventMonitor
from .protocol_catalog import list_protocols
from .simulation import sample_events


def _write_json(data: object, output: str | None) -> None:
    rendered = json.dumps(data, indent=2, sort_keys=True)
    if output:
        Path(output).write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


def main() -> int:
    parser = argparse.ArgumentParser(prog="kerbforge-coercion", description="Safe AD coercion-surface review")
    sub = parser.add_subparsers(dest="command", required=True)
    catalog = sub.add_parser("catalog", help="Print protocol review catalogue")
    catalog.add_argument("--output")
    probe = sub.add_parser("probe", help="Check TCP reachability only")
    probe.add_argument("host")
    probe.add_argument("--timeout", type=float, default=2.0)
    probe.add_argument("--output")
    simulate = sub.add_parser("simulate", help="Generate synthetic events and correlation findings")
    simulate.add_argument("--output")
    correlate = sub.add_parser("correlate", help="Correlate externally collected JSONL events")
    correlate.add_argument("events", help="Path to normalized JSONL events")
    correlate.add_argument("--window", type=int, default=120)
    correlate.add_argument("--output")
    args = parser.parse_args()

    if args.command == "catalog":
        _write_json(list_protocols(), args.output)
    elif args.command == "probe":
        _write_json(probe_common_ad_ports(args.host, args.timeout), args.output)
    elif args.command == "simulate":
        monitor = EventMonitor()
        monitor.extend(sample_events())
        events = monitor.export()
        result = {"events": events, "findings": correlate_events(events)}
        _write_json(result, args.output)
    elif args.command == "correlate":
        monitor = EventMonitor()
        monitor.load_jsonl(args.events)
        result = {"events_loaded": len(monitor.events),
                  "findings": correlate_events(monitor.export(), args.window)}
        _write_json(result, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
