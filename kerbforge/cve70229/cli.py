"""CLI for non-destructive CVE-2026-70229 lab assessment."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .assessment import assess_target, load_inventory


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="kerbforge-cve70229",
        description="Non-destructive AD exposure and patch-evidence assessment",
    )
    parser.add_argument("target", help="Domain controller hostname or IP")
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--inventory", help="JSON from Collect-KerbForgeInventory.ps1")
    parser.add_argument("--ldap-port", type=int, default=389)
    parser.add_argument("--ldaps-port", type=int, default=636)
    parser.add_argument("--output", default="kerbforge-cve-2026-70229.json")
    args = parser.parse_args()

    inventory = load_inventory(args.inventory) if args.inventory else None
    report = assess_target(args.target, timeout=args.timeout, inventory=inventory,
                           ldap_port=args.ldap_port, ldaps_port=args.ldaps_port)
    rendered = json.dumps(report, indent=2, sort_keys=True, default=str)
    Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    print(f"\n[+] Report written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
