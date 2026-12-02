from __future__ import annotations
import argparse
import sys
from .core.config import AppConfig
from .core.session import LDAPSession
from .core.exceptions import KerbForgeError
from .discovery.domain import discover_rootdse
from .discovery.domain_controller import discover_domain_controllers
from .discovery.ldap_inventory import inventory_objects
from .assessment.rbcd_audit import audit_rbcd
from .assessment.shadow_credential_audit import audit_shadow_credentials
from .assessment.permissions import assess_directory_read_access
from .reporting.json_report import write_report
from .reporting.engagement_log import configure_logging

def build_parser():
    parser = argparse.ArgumentParser(description="KerbForge read-only AD assessment")
    parser.add_argument("--config", help="YAML configuration file")
    parser.add_argument("--domain")
    parser.add_argument("--dc", dest="domain_controller")
    parser.add_argument("--username")
    parser.add_argument("--password-env")
    parser.add_argument("--output")
    return parser

def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.config:
            config = AppConfig.from_file(args.config)
        else:
            if not args.domain:
                raise KerbForgeError("Provide --config or --domain")
            from .core.config import TargetConfig, AuthenticationConfig, ReportingConfig
            config = AppConfig(
                target=TargetConfig(domain=args.domain, domain_controller=args.domain_controller),
                authentication=AuthenticationConfig(
                    mode="simple" if args.username else "anonymous",
                    username=args.username,
                    password_env=args.password_env or "KERBFORGE_PASSWORD"),
                reporting=ReportingConfig(output=args.output or "kerbforge-report.json"))
        if args.domain:
            config.target.domain = args.domain
        if args.domain_controller:
            config.target.domain_controller = args.domain_controller
        if args.username:
            config.authentication.username = args.username
            config.authentication.mode = "simple"
        if args.password_env:
            config.authentication.password_env = args.password_env
        if args.output:
            config.reporting.output = args.output

        log = configure_logging(config.reporting.log_level)
        dc_records = []
        if not config.target.domain_controller:
            dc_records = discover_domain_controllers(config.target.domain)
            if not dc_records:
                raise KerbForgeError("No domain controllers found via DNS SRV")
            config.target.domain_controller = dc_records[0]["host"]
            log.info("Selected DC from DNS SRV: %s", config.target.domain_controller)

        with LDAPSession.connect(config) as session:
            conn = session.connection
            rootdse = discover_rootdse(conn)
            base_dn = config.target.base_dn or rootdse.get("defaultNamingContext")
            if isinstance(base_dn, list):
                base_dn = base_dn[0]
            if not base_dn:
                raise KerbForgeError("Could not determine defaultNamingContext; set target.base_dn")
            log.info("Connected to %s; base DN: %s", session.target.host, base_dn)
            sections = {
                "rootdse": rootdse,
                "directory_read_access": assess_directory_read_access(conn, base_dn),
                "inventory": inventory_objects(
                    conn, base_dn,
                    include_users=config.assessment.include_users,
                    include_computers=config.assessment.include_computers,
                    limit=config.assessment.inventory_limit),
                "rbcd": audit_rbcd(conn, base_dn, config.assessment.inventory_limit)
                        if config.assessment.check_rbcd else [],
                "shadow_credentials": audit_shadow_credentials(
                    conn, base_dn, config.assessment.inventory_limit)
                        if config.assessment.check_shadow_credentials else [],
                "domain_controllers": dc_records,
            }
            write_report(config.reporting.output,
                         target={"domain": config.target.domain,
                                 "domain_controller": session.target.host,
                                 "base_dn": base_dn},
                         sections=sections)
            log.info("Report written to %s", config.reporting.output)
        return 0
    except KerbForgeError as exc:
        print(f"[!] KerbForge: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("[!] Interrupted by operator", file=sys.stderr)
        return 130

if __name__ == "__main__":
    raise SystemExit(main())
