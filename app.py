#!/usr/bin/env python3
"""Flask web UI — Zero-Trust Access Management Platform, port 3131.

Offline planning/audit tool for your own organisation. No real identity
provider is contacted; evaluations record what a policy would decide.
"""
from datetime import date

from flask import Flask, Response, abort, redirect, render_template, request, url_for

import db as dbmod
import demo_data
import identities as idmod
import policies as polmod
import reports as rep
import requests_workflow as reqmod

app = Flask(__name__)


def conn():
    return dbmod.get_db()


def today():
    return date.today().isoformat()


def _int_or_none(value):
    return int(value) if value else None


@app.route("/")
def dashboard():
    with conn() as c:
        reqmod.expire_requests(c, today())
        metrics = idmod.dashboard_metrics(c, today())
        audit = dbmod.recent_audit(c, 10)
        evaluations = polmod.list_evaluations(c, limit=5)
        findings = rep.findings(c)[:6]
    return render_template("dashboard.html", m=metrics, audit=audit,
                           evaluations=evaluations, findings=findings,
                           today=today())


@app.route("/demo", methods=["POST"])
def load_demo():
    with conn() as c:
        demo_data.load_demo(c, today())
    return redirect(url_for("dashboard"))


# --- identities -----------------------------------------------------------

@app.route("/identities", methods=["GET", "POST"])
def identity_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                idmod.add_identity(
                    c, request.form.get("username", ""),
                    full_name=request.form.get("full_name", ""),
                    email=request.form.get("email", ""),
                    department=request.form.get("department", ""),
                    role=request.form.get("role", "employee"),
                    status=request.form.get("status", "active"),
                    mfa_enrolled=request.form.get("mfa_enrolled"),
                    risk_level=request.form.get("risk_level", "low"))
                return redirect(url_for("identity_list"))
            except ValueError as exc:
                error = str(exc)
        identities = idmod.list_identities(
            c, status=request.args.get("status") or None,
            search=request.args.get("q") or None)
    for i in identities:
        i["risk_score"] = idmod.identity_risk(i)
    return render_template("identities.html", identities=identities,
                           error=error, roles=idmod.ROLES,
                           statuses=idmod.IDENTITY_STATUSES,
                           risk_levels=idmod.RISK_LEVELS)


@app.route("/identities/<int:identity_id>", methods=["GET", "POST"])
def identity_detail(identity_id):
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                if request.form.get("action") == "delete":
                    idmod.delete_identity(c, identity_id)
                    return redirect(url_for("identity_list"))
                if request.form.get("action") == "revoke_sessions":
                    reqmod.revoke_all_sessions(c, identity_id)
                else:
                    idmod.update_identity(
                        c, identity_id, request.form.get("username", ""),
                        full_name=request.form.get("full_name", ""),
                        email=request.form.get("email", ""),
                        department=request.form.get("department", ""),
                        role=request.form.get("role", "employee"),
                        status=request.form.get("status", "active"),
                        mfa_enrolled=request.form.get("mfa_enrolled"),
                        risk_level=request.form.get("risk_level", "low"))
                return redirect(url_for("identity_detail",
                                        identity_id=identity_id))
            except ValueError as exc:
                error = str(exc)
        identity = idmod.get_identity(c, identity_id)
        if identity is None:
            abort(404)
        devices = idmod.list_devices(c, identity_id=identity_id)
        requests_ = reqmod.list_requests(c, identity_id=identity_id)
        sessions = [s for s in reqmod.list_sessions(c)
                    if s["identity_id"] == identity_id]
    identity["risk_score"] = idmod.identity_risk(identity)
    return render_template("identity_detail.html", i=identity, devices=devices,
                           requests=requests_, sessions=sessions, error=error,
                           roles=idmod.ROLES, statuses=idmod.IDENTITY_STATUSES,
                           risk_levels=idmod.RISK_LEVELS)


# --- devices --------------------------------------------------------------

@app.route("/devices", methods=["GET", "POST"])
def device_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                idmod.add_device(
                    c, request.form.get("name", ""),
                    identity_id=_int_or_none(request.form.get("identity_id")),
                    device_type=request.form.get("device_type", "laptop"),
                    os=request.form.get("os", ""),
                    trust_level=request.form.get("trust_level", "untrusted"),
                    disk_encrypted=request.form.get("disk_encrypted"),
                    antivirus=request.form.get("antivirus"),
                    os_patched=request.form.get("os_patched"),
                    status=request.form.get("status", "active"))
                return redirect(url_for("device_list"))
            except ValueError as exc:
                error = str(exc)
        devices = idmod.list_devices(
            c, trust_level=request.args.get("trust") or None,
            search=request.args.get("q") or None)
        identities = idmod.list_identities(c)
    for d in devices:
        d["risk_score"] = idmod.device_risk(d)
    return render_template("devices.html", devices=devices,
                           identities=identities, error=error,
                           device_types=idmod.DEVICE_TYPES,
                           trust_levels=idmod.TRUST_LEVELS,
                           statuses=idmod.DEVICE_STATUSES)


@app.route("/devices/<int:device_id>", methods=["GET", "POST"])
def device_detail(device_id):
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                if request.form.get("action") == "delete":
                    idmod.delete_device(c, device_id)
                    return redirect(url_for("device_list"))
                idmod.update_device(
                    c, device_id, request.form.get("name", ""),
                    identity_id=_int_or_none(request.form.get("identity_id")),
                    device_type=request.form.get("device_type", "laptop"),
                    os=request.form.get("os", ""),
                    trust_level=request.form.get("trust_level", "untrusted"),
                    disk_encrypted=request.form.get("disk_encrypted"),
                    antivirus=request.form.get("antivirus"),
                    os_patched=request.form.get("os_patched"),
                    status=request.form.get("status", "active"))
                return redirect(url_for("device_detail", device_id=device_id))
            except ValueError as exc:
                error = str(exc)
        device = idmod.get_device(c, device_id)
        if device is None:
            abort(404)
        identities = idmod.list_identities(c)
    device["risk_score"] = idmod.device_risk(device)
    return render_template("device_detail.html", d=device,
                           identities=identities, error=error,
                           device_types=idmod.DEVICE_TYPES,
                           trust_levels=idmod.TRUST_LEVELS,
                           statuses=idmod.DEVICE_STATUSES)


# --- resources ------------------------------------------------------------

@app.route("/resources", methods=["GET", "POST"])
def resource_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                idmod.add_resource(
                    c, request.form.get("name", ""),
                    resource_type=request.form.get("resource_type", "application"),
                    sensitivity=request.form.get("sensitivity", "internal"),
                    owner=request.form.get("owner", ""),
                    description=request.form.get("description", ""),
                    status=request.form.get("status", "active"))
                return redirect(url_for("resource_list"))
            except ValueError as exc:
                error = str(exc)
        resources = idmod.list_resources(
            c, sensitivity=request.args.get("sensitivity") or None,
            search=request.args.get("q") or None)
    return render_template("resources.html", resources=resources, error=error,
                           resource_types=idmod.RESOURCE_TYPES,
                           sensitivities=idmod.SENSITIVITIES,
                           statuses=idmod.RESOURCE_STATUSES)


@app.route("/resources/<int:resource_id>", methods=["GET", "POST"])
def resource_detail(resource_id):
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                if request.form.get("action") == "delete":
                    idmod.delete_resource(c, resource_id)
                    return redirect(url_for("resource_list"))
                idmod.update_resource(
                    c, resource_id, request.form.get("name", ""),
                    resource_type=request.form.get("resource_type", "application"),
                    sensitivity=request.form.get("sensitivity", "internal"),
                    owner=request.form.get("owner", ""),
                    description=request.form.get("description", ""),
                    status=request.form.get("status", "active"))
                return redirect(url_for("resource_detail",
                                        resource_id=resource_id))
            except ValueError as exc:
                error = str(exc)
        resource = idmod.get_resource(c, resource_id)
        if resource is None:
            abort(404)
        policies = polmod.list_policies(c, resource_id=resource_id)
    return render_template("resource_detail.html", r=resource,
                           policies=policies, error=error,
                           resource_types=idmod.RESOURCE_TYPES,
                           sensitivities=idmod.SENSITIVITIES,
                           statuses=idmod.RESOURCE_STATUSES)


# --- policies + evaluation ------------------------------------------------

def _policy_fields():
    nets = request.form.getlist("allowed_networks")
    return dict(
        resource_id=_int_or_none(request.form.get("resource_id")),
        target_group=request.form.get("target_group", ""),
        require_mfa=request.form.get("require_mfa"),
        require_compliant_device=request.form.get("require_compliant_device"),
        min_trust=request.form.get("min_trust", "untrusted"),
        allowed_networks=nets or "office,vpn,home",
        max_risk=request.form.get("max_risk", 70),
        enabled=request.form.get("enabled"),
        description=request.form.get("description", ""))


@app.route("/policies", methods=["GET", "POST"])
def policy_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                polmod.add_policy(c, request.form.get("name", ""),
                                  **_policy_fields())
                return redirect(url_for("policy_list"))
            except ValueError as exc:
                error = str(exc)
        policies = polmod.list_policies(c, search=request.args.get("q") or None)
        resources = idmod.list_resources(c)
    return render_template("policies.html", policies=policies,
                           resources=resources, error=error,
                           trust_levels=idmod.TRUST_LEVELS,
                           networks=polmod.NETWORKS)


@app.route("/policies/<int:policy_id>", methods=["GET", "POST"])
def policy_detail(policy_id):
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                if request.form.get("action") == "delete":
                    polmod.delete_policy(c, policy_id)
                    return redirect(url_for("policy_list"))
                polmod.update_policy(c, policy_id,
                                     request.form.get("name", ""),
                                     **_policy_fields())
                return redirect(url_for("policy_detail", policy_id=policy_id))
            except ValueError as exc:
                error = str(exc)
        policy = polmod.get_policy(c, policy_id)
        if policy is None:
            abort(404)
        resources = idmod.list_resources(c)
    policy["networks_list"] = polmod.parse_networks(policy["allowed_networks"])
    return render_template("policy_detail.html", p=policy, resources=resources,
                           error=error, trust_levels=idmod.TRUST_LEVELS,
                           networks=polmod.NETWORKS)


@app.route("/evaluate", methods=["GET", "POST"])
def evaluate_page():
    error, result = None, None
    with conn() as c:
        if request.method == "POST":
            try:
                result = polmod.evaluate(
                    c, int(request.form["identity_id"]),
                    int(request.form["resource_id"]),
                    device_id=_int_or_none(request.form.get("device_id")),
                    network=request.form.get("network", "office"),
                    mfa_verified=request.form.get("mfa_verified"),
                    create_session=bool(request.form.get("create_session")))
            except (ValueError, KeyError) as exc:
                error = str(exc)
        identities = idmod.list_identities(c)
        devices = idmod.list_devices(c)
        resources = idmod.list_resources(c)
        evaluations = polmod.list_evaluations(c, limit=20)
    return render_template("evaluate.html", result=result, error=error,
                           identities=identities, devices=devices,
                           resources=resources, evaluations=evaluations,
                           networks=polmod.NETWORKS)


# --- requests + sessions --------------------------------------------------

@app.route("/requests", methods=["GET", "POST"])
def request_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                reqmod.create_request(
                    c, int(request.form["identity_id"]),
                    int(request.form["resource_id"]),
                    justification=request.form.get("justification", ""),
                    duration_days=request.form.get("duration_days", 30),
                    today=today())
                return redirect(url_for("request_list"))
            except (ValueError, KeyError) as exc:
                error = str(exc)
        reqmod.expire_requests(c, today())
        requests_ = reqmod.list_requests(
            c, status=request.args.get("status") or None)
        identities = idmod.list_identities(c, status="active")
        resources = idmod.list_resources(c)
    return render_template("requests.html", requests=requests_,
                           identities=identities, resources=resources,
                           error=error, statuses=reqmod.REQUEST_STATUSES)


@app.route("/requests/<int:request_id>/<action>", methods=["POST"])
def request_action(request_id, action):
    error = None
    with conn() as c:
        try:
            approver = request.form.get("approver", "")
            note = request.form.get("note", "")
            if action == "approve":
                reqmod.approve_request(c, request_id, approver, note,
                                       today=today())
            elif action == "deny":
                reqmod.deny_request(c, request_id, approver, note,
                                    today=today())
            elif action == "revoke":
                reqmod.revoke_request(c, request_id, approver)
            else:
                abort(404)
        except ValueError as exc:
            error = str(exc)
    if error:
        return render_template("error.html", error=error), 400
    return redirect(url_for("request_list"))


@app.route("/sessions")
def session_list():
    with conn() as c:
        sessions = reqmod.list_sessions(
            c, status=request.args.get("status") or None)
    return render_template("sessions.html", sessions=sessions,
                           statuses=reqmod.SESSION_STATUSES)


@app.route("/sessions/<int:session_id>/revoke", methods=["POST"])
def session_revoke(session_id):
    with conn() as c:
        try:
            reqmod.revoke_session(c, session_id)
        except ValueError as exc:
            return render_template("error.html", error=str(exc)), 400
    return redirect(url_for("session_list"))


@app.route("/history")
def history():
    with conn() as c:
        audit = dbmod.recent_audit(c, 100)
        evaluations = polmod.list_evaluations(c, limit=50)
    return render_template("history.html", audit=audit,
                           evaluations=evaluations)


@app.route("/reports")
def reports_page():
    with conn() as c:
        report = rep.markdown_report(c, today())
    return render_template("reports.html", report=report)


def _download(body, filename, mimetype):
    return Response(body, mimetype=mimetype, headers={
        "Content-Disposition": f"attachment; filename={filename}"})


@app.route("/reports/markdown")
def report_markdown():
    with conn() as c:
        return _download(rep.markdown_report(c, today()),
                         "zero-trust-report.md", "text/markdown")


@app.route("/reports/<name>.csv")
def report_csv(name):
    builders = {"identities": rep.identities_csv, "devices": rep.devices_csv,
                "resources": rep.resources_csv, "policies": rep.policies_csv,
                "requests": rep.requests_csv,
                "evaluations": rep.evaluations_csv,
                "sessions": rep.sessions_csv}
    if name not in builders:
        abort(404)
    with conn() as c:
        return _download(builders[name](c), f"{name}.csv", "text/csv")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=3131, debug=False)
