"""CLI for real authenticated LDAP inventory and Windows event correlation."""
from __future__ import annotations
import argparse, getpass, json, os
from pathlib import Path
from .ldap_collector import collect_ldap_inventory
from .windows_events import load_windows_events
from .monitor import follow_event_stream
from kerbforge.coercion.correlation import correlate_events

def main() -> int:
    parser=argparse.ArgumentParser(prog="kerbforge-live", description="Read-only live AD collection")
    sub=parser.add_subparsers(dest="command", required=True)
    ldap=sub.add_parser("ldap", help="Authenticate to LDAPS and collect directory inventory")
    ldap.add_argument("dc"); ldap.add_argument("--user", required=True)
    ldap.add_argument("--port", type=int, default=636); ldap.add_argument("--limit", type=int, default=500)
    ldap.add_argument("--output", default="kerbforge-live-ldap.json")
    ldap.add_argument("--skip-cert-validation", action="store_true",
                       help="Lab-only; disables TLS certificate validation")
    events=sub.add_parser("events", help="Correlate actual Windows Event Log export")
    events.add_argument("input"); events.add_argument("--window", type=int, default=120)
    events.add_argument("--output", default="kerbforge-live-events.json")
    monitor=sub.add_parser("monitor", help="Follow a live JSONL stream from Windows Event Forwarding")
    monitor.add_argument("input", help="JSONL file appended by Collect-KerbForgeWEF.ps1")
    monitor.add_argument("--window", type=int, default=120)
    monitor.add_argument("--poll", type=float, default=1.0)
    monitor.add_argument("--from-start", action="store_true")
    monitor.add_argument("--stop-after", type=int, default=None, help="Stop after N new events (useful for testing)")
    monitor.add_argument("--output", default="kerbforge-live-alerts.jsonl")
    args=parser.parse_args()
    if args.command == "ldap":
        password=os.environ.get("KERBFORGE_LDAP_PASSWORD") or getpass.getpass("LDAP password: ")
        result=collect_ldap_inventory(args.dc, args.user, password, port=args.port,
            validate_cert=not args.skip_cert_validation, computer_limit=args.limit)
        Path(args.output).write_text(json.dumps(result, indent=2, default=str)+"\n", encoding="utf-8")
        print(json.dumps({k:v for k,v in result.items() if k != "computers"}, indent=2, default=str))
    elif args.command == "events":
        records=load_windows_events(args.input)
        findings=correlate_events(records, args.window)
        result={"input":args.input, "events_loaded":len(records), "findings":findings,
                "note":"Heuristic triage only; event proximity does not prove coercion or relay."}
        Path(args.output).write_text(json.dumps(result, indent=2, default=str)+"\n", encoding="utf-8")
        print(json.dumps(result, indent=2, default=str))
    else:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        def emit(finding):
            line = json.dumps(finding, default=str)
            with output_path.open("a", encoding="utf-8") as out:
                out.write(line + "\n")
            print(line, flush=True)
        print(f"[*] Following {args.input}; press Ctrl+C to stop", flush=True)
        try:
            count = follow_event_stream(args.input, window_seconds=args.window,
                poll_seconds=args.poll, from_start=args.from_start,
                stop_after=args.stop_after, on_finding=emit)
            if args.stop_after is not None:
                print(f"[+] Processed {count} events")
        except KeyboardInterrupt:
            print("\n[+] Monitor stopped")
        print(f"[+] Findings appended to {args.output}")
    if args.command != "monitor":
        print(f"\n[+] Wrote {args.output}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
