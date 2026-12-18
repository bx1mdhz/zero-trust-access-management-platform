"""Markdown and CSV reports for the zero-trust register."""
import csv
import io

import identities as idmod
import policies as polmod
import requests_workflow as reqmod


def _csv(headers, rows):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(headers)
    writer.writerows(rows)
    return buf.getvalue()


def identities_csv(conn):
    rows = [[i["username"], i["full_name"], i["email"], i["department"],
             i["role"], i["status"], "yes" if i["mfa_enrolled"] else "no",
             i["risk_level"], idmod.identity_risk(i)]
            for i in idmod.list_identities(conn)]
    return _csv(["username", "full_name", "email", "department", "role",
                 "status", "mfa_enrolled", "risk_level", "risk_score"], rows)


def devices_csv(conn):
    rows = [[d["name"], d["owner"] or "", d["device_type"], d["os"],
             d["trust_level"], "yes" if d["compliant"] else "no",
             "yes" if d["disk_encrypted"] else "no",
             "yes" if d["antivirus"] else "no",
             "yes" if d["os_patched"] else "no", d["status"],
             idmod.device_risk(d)] for d in idmod.list_devices(conn)]
    return _csv(["name", "owner", "type", "os", "trust_level", "compliant",
                 "disk_encrypted", "antivirus", "os_patched", "status",
                 "risk_score"], rows)


def resources_csv(conn):
    rows = [[r["name"], r["resource_type"], r["sensitivity"], r["owner"],
             r["status"]] for r in idmod.list_resources(conn)]
    return _csv(["name", "type", "sensitivity", "owner", "status"], rows)


def policies_csv(conn):
    rows = [[p["name"], p["resource_name"] or "ALL", p["target_group"] or "ALL",
             "yes" if p["require_mfa"] else "no",
             "yes" if p["require_compliant_device"] else "no",
             p["min_trust"], p["allowed_networks"], p["max_risk"],
             "yes" if p["enabled"] else "no"]
            for p in polmod.list_policies(conn)]
    return _csv(["name", "resource", "target_group", "require_mfa",
                 "require_compliant_device", "min_trust", "allowed_networks",
                 "max_risk", "enabled"], rows)


def requests_csv(conn):
    rows = [[r["id"], r["username"], r["resource_name"], r["status"],
             r["duration_days"], r["approver"], r["expires_date"],
             r["justification"]] for r in reqmod.list_requests(conn)]
    return _csv(["id", "username", "resource", "status", "duration_days",
                 "approver", "expires_date", "justification"], rows)


def evaluations_csv(conn):
    rows = [[e["id"], e["created_at"], e["username"] or "",
             e["resource_name"] or "", e["device_name"] or "", e["decision"],
             e["risk_score"], e["network"],
             "yes" if e["mfa_verified"] else "no", e["reasons"]]
            for e in polmod.list_evaluations(conn, limit=1000)]
    return _csv(["id", "created_at", "username", "resource", "device",
                 "decision", "risk_score", "network", "mfa_verified",
                 "reasons"], rows)


def sessions_csv(conn):
    rows = [[s["id"], s["username"] or "", s["resource_name"] or "",
             s["device_name"] or "", s["network"], s["risk_score"],
             s["status"], s["started_at"], s["expires_at"]]
            for s in reqmod.list_sessions(conn, limit=1000)]
    return _csv(["id", "username", "resource", "device", "network",
                 "risk_score", "status", "started_at", "expires_at"], rows)


def findings(conn):
    """Simple zero-trust hygiene findings from the register."""
    out = []
    for i in idmod.list_identities(conn, status="active"):
        if not i["mfa_enrolled"]:
            out.append(f"Identity {i['username']} has no MFA enrolled.")
        if i["risk_level"] in ("high", "critical"):
            out.append(f"Identity {i['username']} is {i['risk_level']} risk.")
    for d in idmod.list_devices(conn):
        if d["status"] == "active" and not d["compliant"]:
            out.append(f"Device {d['name']} is not compliant.")
        if d["status"] == "active" and d["trust_level"] == "untrusted":
            out.append(f"Device {d['name']} is untrusted.")
    for r in idmod.list_resources(conn):
        if r["sensitivity"] in ("confidential", "restricted"):
            specific = [p for p in polmod.list_policies(conn, enabled=True)
                        if p["resource_id"] == r["id"]]
            if not specific:
                out.append(f"Sensitive resource {r['name']} has no "
                           "resource-specific policy.")
    pending = reqmod.list_requests(conn, status="pending")
    if pending:
        out.append(f"{len(pending)} access request(s) waiting for approval.")
    return out


def markdown_report(conn, today):
    m = idmod.dashboard_metrics(conn, today)
    lines = [
        "# Zero-Trust Access Management Report",
        "",
        f"Generated: {today} · Offline planning/audit register — no real "
        "identity provider was contacted and no real access was granted.",
        "",
        "## Summary",
        "",
        f"- Identities: {m['identities']} ({m['active_identities']} active, "
        f"{m['no_mfa']} without MFA, {m['high_risk_identities']} high risk)",
        f"- Devices: {m['devices']} ({m['compliant_devices']} compliant, "
        f"{m['untrusted_devices']} untrusted)",
        f"- Resources: {m['resources']} "
        f"({m['restricted_resources']} restricted)",
        f"- Enabled policies: {m['policies']}",
        f"- Pending access requests: {m['pending_requests']}",
        f"- Active sessions: {m['active_sessions']}",
        f"- Evaluations: {m['evaluations']} (allow {m['allowed']}, "
        f"deny {m['denied']}, step-up MFA {m['step_up']})",
        "",
        "## Findings",
        "",
    ]
    found = findings(conn)
    lines += [f"- {f}" for f in found] or ["- No findings."]
    lines += ["", "## Policies", "",
              "| Policy | Resource | MFA | Compliant device | Min trust | "
              "Networks | Max risk |",
              "|---|---|---|---|---|---|---|"]
    for p in polmod.list_policies(conn):
        lines.append(
            f"| {p['name']} | {p['resource_name'] or 'ALL'} | "
            f"{'yes' if p['require_mfa'] else 'no'} | "
            f"{'yes' if p['require_compliant_device'] else 'no'} | "
            f"{p['min_trust']} | {p['allowed_networks']} | {p['max_risk']} |")
    lines += ["", "## Recent evaluations", "",
              "| When | User | Resource | Decision | Risk | Reasons |",
              "|---|---|---|---|---|---|"]
    for e in polmod.list_evaluations(conn, limit=20):
        reasons = (e["reasons"] or "").replace("|", "/")
        lines.append(f"| {e['created_at']} | {e['username'] or ''} | "
                     f"{e['resource_name'] or ''} | {e['decision']} | "
                     f"{e['risk_score']} | {reasons} |")
    lines += ["", "---", "By KADIM Mohamed", ""]
    return "\n".join(lines)
