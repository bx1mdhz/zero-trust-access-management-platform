"""DEMO data for a fictional organisation. Replaces all current data."""
import db as dbmod
import identities as idmod
import policies as polmod
import requests_workflow as reqmod


def load_demo(conn, today="2026-12-17"):
    dbmod.clear_all(conn)
    people = [
        # username, name, dept, role, status, mfa, risk
        ("sara.admin", "DEMO Sara Admin", "IT", "admin", "active", True, "medium"),
        ("omar.dev", "DEMO Omar Developer", "Engineering", "employee", "active", True, "low"),
        ("lina.hr", "DEMO Lina HR", "HR", "manager", "active", True, "low"),
        ("yassine.fin", "DEMO Yassine Finance", "Finance", "employee", "active", True, "medium"),
        ("karim.contractor", "DEMO Karim Contractor", "Engineering", "contractor", "active", False, "high"),
        ("nadia.sales", "DEMO Nadia Sales", "Sales", "employee", "active", False, "low"),
        ("old.account", "DEMO Old Account", "IT", "employee", "disabled", False, "critical"),
        ("svc.backup", "DEMO Backup Service", "IT", "service", "active", False, "medium"),
    ]
    ids = {}
    for username, name, dept, role, status, mfa, risk in people:
        ids[username] = idmod.add_identity(
            conn, username, full_name=name,
            email=f"{username}@demo.example", department=dept, role=role,
            status=status, mfa_enrolled=mfa, risk_level=risk)

    devices = [
        # name, owner, type, trust, enc, av, patched, status
        ("DEMO-LT-SARA", "sara.admin", "laptop", "trusted", True, True, True, "active"),
        ("DEMO-LT-OMAR", "omar.dev", "laptop", "managed", True, True, True, "active"),
        ("DEMO-LT-LINA", "lina.hr", "laptop", "managed", True, True, False, "active"),
        ("DEMO-LT-YASSINE", "yassine.fin", "laptop", "trusted", True, True, True, "active"),
        ("DEMO-BYOD-KARIM", "karim.contractor", "laptop", "untrusted", False, True, False, "active"),
        ("DEMO-PHONE-NADIA", "nadia.sales", "phone", "untrusted", True, False, True, "active"),
        ("DEMO-SRV-BACKUP", "svc.backup", "server", "trusted", True, True, True, "active"),
        ("DEMO-LT-LOST", "omar.dev", "laptop", "managed", True, True, True, "blocked"),
    ]
    dev = {}
    for name, owner, dtype, trust, enc, av, patched, status in devices:
        dev[name] = idmod.add_device(
            conn, name, identity_id=ids[owner], device_type=dtype,
            os="DEMO OS", trust_level=trust, disk_encrypted=enc,
            antivirus=av, os_patched=patched, status=status,
            last_seen=today)

    resources = [
        ("DEMO Email", "saas", "internal", "IT"),
        ("DEMO HR Portal", "application", "confidential", "HR"),
        ("DEMO Finance ERP", "application", "restricted", "Finance"),
        ("DEMO Code Repository", "saas", "confidential", "Engineering"),
        ("DEMO Customer Database", "database", "restricted", "IT"),
        ("DEMO Public Website CMS", "application", "internal", "Sales"),
    ]
    res = {}
    for name, rtype, sens, owner in resources:
        res[name] = idmod.add_resource(
            conn, name, resource_type=rtype, sensitivity=sens, owner=owner,
            description="DEMO resource for planning only.")

    polmod.add_policy(
        conn, "DEMO Baseline MFA", require_mfa=True,
        allowed_networks="office,vpn,home", max_risk=80,
        description="DEMO: everyone needs MFA, no public networks.")
    polmod.add_policy(
        conn, "DEMO Finance ERP strict", resource_id=res["DEMO Finance ERP"],
        require_mfa=True, require_compliant_device=True, min_trust="trusted",
        allowed_networks="office,vpn", max_risk=50,
        description="DEMO: finance needs trusted compliant device.")
    polmod.add_policy(
        conn, "DEMO Customer DB strict",
        resource_id=res["DEMO Customer Database"], require_mfa=True,
        require_compliant_device=True, min_trust="managed",
        allowed_networks="office,vpn", max_risk=55)
    polmod.add_policy(
        conn, "DEMO Contractors limited", target_group="contractor",
        require_mfa=True, require_compliant_device=True,
        allowed_networks="vpn", max_risk=60)
    polmod.add_policy(
        conn, "DEMO HR portal", resource_id=res["DEMO HR Portal"],
        target_group="HR", require_mfa=True, allowed_networks="office,vpn,home",
        max_risk=70)
    polmod.add_policy(
        conn, "DEMO Disabled example policy", require_mfa=False,
        enabled=False, description="DEMO: disabled policies never apply.")

    r1 = reqmod.create_request(conn, ids["omar.dev"],
                               res["DEMO Customer Database"],
                               "DEMO: fix a reporting bug", 14, today=today)
    reqmod.approve_request(conn, r1, "sara.admin", "DEMO approved",
                           today=today)
    reqmod.create_request(conn, ids["karim.contractor"],
                          res["DEMO Code Repository"],
                          "DEMO: contractor sprint work", 30, today=today)
    r3 = reqmod.create_request(conn, ids["nadia.sales"],
                               res["DEMO Finance ERP"],
                               "DEMO: check an invoice", 7, today=today)
    reqmod.deny_request(conn, r3, "yassine.fin",
                        "DEMO: sales does not need ERP access", today=today)
    reqmod.create_request(conn, ids["lina.hr"], res["DEMO HR Portal"],
                          "DEMO: payroll review", 90, today=today)
    r5 = reqmod.create_request(conn, ids["yassine.fin"],
                               res["DEMO Finance ERP"],
                               "DEMO: month-end closing", 30, today=today)
    reqmod.approve_request(conn, r5, "sara.admin", today=today)

    # Sample evaluations: allow, step-up and deny outcomes.
    polmod.evaluate(conn, ids["sara.admin"], res["DEMO Customer Database"],
                    device_id=dev["DEMO-LT-SARA"], network="office",
                    mfa_verified=True, create_session=True)
    polmod.evaluate(conn, ids["omar.dev"], res["DEMO Code Repository"],
                    device_id=dev["DEMO-LT-OMAR"], network="home",
                    mfa_verified=False)
    polmod.evaluate(conn, ids["karim.contractor"], res["DEMO Finance ERP"],
                    device_id=dev["DEMO-BYOD-KARIM"], network="public",
                    mfa_verified=False)
    polmod.evaluate(conn, ids["yassine.fin"], res["DEMO Finance ERP"],
                    device_id=dev["DEMO-LT-YASSINE"], network="vpn",
                    mfa_verified=True, create_session=True)
    polmod.evaluate(conn, ids["old.account"], res["DEMO Email"],
                    network="office", mfa_verified=False)
    polmod.evaluate(conn, ids["nadia.sales"], res["DEMO Email"],
                    device_id=dev["DEMO-PHONE-NADIA"], network="home",
                    mfa_verified=False)
    dbmod.audit(conn, "demo_loaded", "DEMO data loaded")
    conn.commit()
    return {"identities": len(ids), "devices": len(dev),
            "resources": len(res), "policies": 6, "requests": 5,
            "evaluations": 6}
