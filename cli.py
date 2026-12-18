#!/usr/bin/env python3
"""CLI for the Zero-Trust Access Management Platform (offline register)."""
import argparse
import sys
from datetime import date

import db as dbmod
import demo_data
import identities as idmod
import policies as polmod
import reports as rep
import requests_workflow as reqmod


def _resolve_identity(conn, value):
    ident = (idmod.get_identity(conn, int(value)) if value.isdigit()
             else idmod.get_identity_by_username(conn, value))
    if ident is None:
        raise ValueError(f"identity not found: {value}")
    return ident


def _resolve_resource(conn, value):
    resource = (idmod.get_resource(conn, int(value)) if value.isdigit()
                else idmod.get_resource_by_name(conn, value))
    if resource is None:
        raise ValueError(f"resource not found: {value}")
    return resource


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Zero-trust access management (offline planning/audit).")
    parser.add_argument("--db", default=None, help="SQLite database path")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-demo", help="replace data with DEMO data")
    sub.add_parser("stats", help="show dashboard numbers")
    sub.add_parser("list-policies", help="list access policies")
    sub.add_parser("list-identities", help="list identities")
    sub.add_parser("list-requests", help="list access requests")

    ev = sub.add_parser("evaluate", help="evaluate one access attempt")
    ev.add_argument("identity", help="username or id")
    ev.add_argument("resource", help="resource name or id")
    ev.add_argument("--device", type=int, default=None, help="device id")
    ev.add_argument("--network", default="office",
                    choices=list(polmod.NETWORKS))
    ev.add_argument("--mfa", action="store_true", help="MFA already verified")
    ev.add_argument("--session", action="store_true",
                    help="record a session if allowed")

    rp = sub.add_parser("report", help="print a report")
    rp.add_argument("--format", default="markdown",
                    choices=["markdown", "identities-csv", "devices-csv",
                             "resources-csv", "policies-csv", "requests-csv",
                             "evaluations-csv", "sessions-csv"])

    args = parser.parse_args(argv)
    today = date.today().isoformat()
    conn = dbmod.get_db(args.db)
    try:
        if args.command == "init-demo":
            counts = demo_data.load_demo(conn, today)
            print("DEMO data loaded:", ", ".join(
                f"{k}={v}" for k, v in counts.items()))
        elif args.command == "stats":
            for key, value in idmod.dashboard_metrics(conn, today).items():
                print(f"{key}: {value}")
        elif args.command == "list-policies":
            for p in polmod.list_policies(conn):
                print(f"#{p['id']} {p['name']} resource="
                      f"{p['resource_name'] or 'ALL'} group="
                      f"{p['target_group'] or 'ALL'} mfa={bool(p['require_mfa'])}"
                      f" compliant={bool(p['require_compliant_device'])}"
                      f" min_trust={p['min_trust']}"
                      f" networks={p['allowed_networks']}"
                      f" max_risk={p['max_risk']} enabled={bool(p['enabled'])}")
        elif args.command == "list-identities":
            for i in idmod.list_identities(conn):
                print(f"#{i['id']} {i['username']} dept={i['department']}"
                      f" role={i['role']} status={i['status']}"
                      f" mfa={bool(i['mfa_enrolled'])}"
                      f" risk={idmod.identity_risk(i)}")
        elif args.command == "list-requests":
            for r in reqmod.list_requests(conn):
                print(f"#{r['id']} {r['username']} -> {r['resource_name']}"
                      f" status={r['status']} expires={r['expires_date']}")
        elif args.command == "evaluate":
            identity = _resolve_identity(conn, args.identity)
            resource = _resolve_resource(conn, args.resource)
            result = polmod.evaluate(
                conn, identity["id"], resource["id"], device_id=args.device,
                network=args.network, mfa_verified=args.mfa,
                create_session=args.session)
            print(f"decision: {result['decision']}")
            print(f"risk_score: {result['risk_score']}")
            for reason in result["reasons"]:
                print(f"- {reason}")
        elif args.command == "report":
            builders = {"identities-csv": rep.identities_csv,
                        "devices-csv": rep.devices_csv,
                        "resources-csv": rep.resources_csv,
                        "policies-csv": rep.policies_csv,
                        "requests-csv": rep.requests_csv,
                        "evaluations-csv": rep.evaluations_csv,
                        "sessions-csv": rep.sessions_csv}
            if args.format == "markdown":
                print(rep.markdown_report(conn, today))
            else:
                print(builders[args.format](conn), end="")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
