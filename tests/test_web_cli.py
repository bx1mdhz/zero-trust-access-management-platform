import cli


def test_dashboard_empty(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"Zero-trust dashboard" in resp.data
    assert b"KADIM Mohamed" in resp.data


def test_load_demo_and_dashboard(client):
    assert client.post("/demo").status_code == 302
    resp = client.get("/")
    assert b"Findings" in resp.data
    assert b"step_up_mfa" in resp.data or b"deny" in resp.data


def test_identity_crud_web(client):
    resp = client.post("/identities", data={
        "username": "web.user", "full_name": "Web User", "department": "IT",
        "role": "employee", "status": "active", "risk_level": "low",
        "mfa_enrolled": "on"})
    assert resp.status_code == 302
    assert b"web.user" in client.get("/identities").data
    detail = client.get("/identities/1")
    assert detail.status_code == 200
    client.post("/identities/1", data={
        "username": "web.user2", "role": "manager", "status": "active",
        "risk_level": "medium"})
    assert b"web.user2" in client.get("/identities").data
    client.post("/identities/1", data={"action": "delete"})
    assert b"web.user2" not in client.get("/identities").data


def test_identity_duplicate_shows_error(client):
    client.post("/demo")
    resp = client.post("/identities", data={"username": "sara.admin"})
    assert resp.status_code == 200
    assert b"already exists" in resp.data


def test_device_and_resource_web(client):
    client.post("/demo")
    assert b"DEMO-LT-SARA" in client.get("/devices").data
    assert client.get("/devices/1").status_code == 200
    resp = client.post("/devices", data={
        "name": "LT-NEW", "identity_id": "1", "device_type": "laptop",
        "trust_level": "managed", "status": "active",
        "disk_encrypted": "on", "antivirus": "on", "os_patched": "on"})
    assert resp.status_code == 302
    assert b"DEMO Finance ERP" in client.get("/resources").data
    assert client.get("/resources/1").status_code == 200
    assert client.get("/devices/999").status_code == 404
    assert client.get("/resources/999").status_code == 404
    assert client.get("/identities/999").status_code == 404


def test_policy_web(client):
    client.post("/demo")
    assert b"DEMO Baseline MFA" in client.get("/policies").data
    assert client.get("/policies/1").status_code == 200
    resp = client.post("/policies", data={
        "name": "Web policy", "resource_id": "", "target_group": "",
        "min_trust": "managed", "max_risk": "50", "require_mfa": "on",
        "enabled": "on", "allowed_networks": ["office", "vpn"]})
    assert resp.status_code == 302
    assert b"Web policy" in client.get("/policies").data


def test_evaluate_web(client):
    client.post("/demo")
    resp = client.post("/evaluate", data={
        "identity_id": "1", "resource_id": "5", "device_id": "1",
        "network": "office", "mfa_verified": "on"})
    assert resp.status_code == 200
    assert b"allow" in resp.data
    resp = client.post("/evaluate", data={
        "identity_id": "5", "resource_id": "3", "device_id": "5",
        "network": "public"})
    assert b"deny" in resp.data


def test_requests_web(client):
    client.post("/demo")
    assert b"karim.contractor" in client.get("/requests").data
    resp = client.post("/requests", data={
        "identity_id": "2", "resource_id": "1",
        "justification": "web test", "duration_days": "10"})
    assert resp.status_code == 302
    # self-approval is refused with a 400 error page
    pending = client.get("/requests?status=pending").data
    assert b"web test" in pending
    resp = client.post("/requests/6/approve", data={"approver": "omar.dev"})
    assert resp.status_code == 400
    resp = client.post("/requests/6/approve", data={"approver": "sara.admin"})
    assert resp.status_code == 302


def test_sessions_and_history_web(client):
    client.post("/demo")
    assert b"sara.admin" in client.get("/sessions").data
    assert client.post("/sessions/1/revoke").status_code == 302
    assert client.post("/sessions/1/revoke").status_code == 400
    assert b"demo_loaded" in client.get("/history").data


def test_reports_web(client):
    client.post("/demo")
    assert b"Zero-Trust Access Management Report" in client.get("/reports").data
    md = client.get("/reports/markdown")
    assert md.status_code == 200
    assert "attachment" in md.headers["Content-Disposition"]
    for name in ("identities", "devices", "resources", "policies",
                 "requests", "evaluations", "sessions"):
        resp = client.get(f"/reports/{name}.csv")
        assert resp.status_code == 200, name
        assert resp.mimetype == "text/csv"
    assert client.get("/reports/nope.csv").status_code == 404


def test_cli_init_demo_and_stats(tmp_path, capsys):
    db = str(tmp_path / "cli.db")
    assert cli.main(["--db", db, "init-demo"]) == 0
    out = capsys.readouterr().out
    assert "DEMO data loaded" in out and "identities=8" in out
    assert cli.main(["--db", db, "stats"]) == 0
    assert "identities: 8" in capsys.readouterr().out


def test_cli_list_and_evaluate(tmp_path, capsys):
    db = str(tmp_path / "cli.db")
    cli.main(["--db", db, "init-demo"])
    capsys.readouterr()
    assert cli.main(["--db", db, "list-policies"]) == 0
    assert "DEMO Baseline MFA" in capsys.readouterr().out
    assert cli.main(["--db", db, "list-identities"]) == 0
    assert "sara.admin" in capsys.readouterr().out
    assert cli.main(["--db", db, "list-requests"]) == 0
    assert "pending" in capsys.readouterr().out
    assert cli.main(["--db", db, "evaluate", "sara.admin",
                     "DEMO Customer Database", "--device", "1",
                     "--network", "office", "--mfa", "--session"]) == 0
    out = capsys.readouterr().out
    assert "decision: allow" in out and "risk_score:" in out
    assert cli.main(["--db", db, "evaluate", "karim.contractor",
                     "DEMO Finance ERP", "--network", "public"]) == 0
    assert "decision: deny" in capsys.readouterr().out


def test_cli_report_formats(tmp_path, capsys):
    db = str(tmp_path / "cli.db")
    cli.main(["--db", db, "init-demo"])
    capsys.readouterr()
    assert cli.main(["--db", db, "report"]) == 0
    assert "Zero-Trust" in capsys.readouterr().out
    assert cli.main(["--db", db, "report", "--format", "policies-csv"]) == 0
    assert "DEMO Baseline MFA" in capsys.readouterr().out


def test_cli_unknown_identity(tmp_path, capsys):
    db = str(tmp_path / "cli.db")
    cli.main(["--db", db, "init-demo"])
    capsys.readouterr()
    assert cli.main(["--db", db, "evaluate", "nobody", "DEMO Email"]) == 1
    assert "error:" in capsys.readouterr().err
