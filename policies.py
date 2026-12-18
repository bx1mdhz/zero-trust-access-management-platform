"""Access policies and the zero-trust policy evaluation engine.

The engine is a pure planning/audit simulation: it records what a policy
*would* decide (allow / deny / step-up MFA) and why. It never contacts a
real identity provider and never grants real access.
"""
import db as dbmod
import identities as idmod

NETWORKS = ("office", "vpn", "home", "public")
DECISIONS = ("allow", "deny", "step_up_mfa")
NETWORK_RISK = {"office": 0, "vpn": 5, "home": 10, "public": 25}


def _bool(value):
    return 1 if value in (1, True, "1", "on", "yes", "true") else 0


def parse_networks(value):
    if isinstance(value, (list, tuple)):
        nets = [str(v).strip().lower() for v in value if str(v).strip()]
    else:
        nets = [v.strip().lower() for v in (value or "").split(",") if v.strip()]
    bad = [n for n in nets if n not in NETWORKS]
    if bad:
        raise ValueError(f"unknown network(s): {', '.join(bad)}; "
                         f"use: {', '.join(NETWORKS)}")
    if not nets:
        raise ValueError("at least one allowed network is required")
    return nets


def add_policy(conn, name, resource_id=None, target_group="",
               require_mfa=True, require_compliant_device=False,
               min_trust="untrusted", allowed_networks="office,vpn,home",
               max_risk=70, enabled=True, description=""):
    name = (name or "").strip()
    if not name:
        raise ValueError("policy name is required")
    if min_trust not in idmod.TRUST_LEVELS:
        raise ValueError(f"min_trust must be one of: "
                         f"{', '.join(idmod.TRUST_LEVELS)}")
    nets = parse_networks(allowed_networks)
    try:
        max_risk = int(max_risk)
    except (TypeError, ValueError):
        raise ValueError("max_risk must be a number 0-100")
    if not 0 <= max_risk <= 100:
        raise ValueError("max_risk must be between 0 and 100")
    if resource_id is not None and idmod.get_resource(conn, resource_id) is None:
        raise ValueError("resource not found")
    if conn.execute("SELECT 1 FROM policies WHERE name=?", (name,)).fetchone():
        raise ValueError(f"policy already exists: {name}")
    now = dbmod.now_iso()
    cur = conn.execute(
        "INSERT INTO policies(name, resource_id, target_group, require_mfa,"
        " require_compliant_device, min_trust, allowed_networks, max_risk,"
        " enabled, description, created_at, updated_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (name, resource_id, target_group.strip(), _bool(require_mfa),
         _bool(require_compliant_device), min_trust, ",".join(nets), max_risk,
         _bool(enabled), description.strip(), now, now))
    dbmod.audit(conn, "policy_added", name)
    conn.commit()
    return cur.lastrowid


def get_policy(conn, policy_id):
    row = conn.execute(
        "SELECT p.*, r.name AS resource_name FROM policies p"
        " LEFT JOIN resources r ON r.id=p.resource_id WHERE p.id=?",
        (policy_id,)).fetchone()
    return dict(row) if row else None


def list_policies(conn, enabled=None, resource_id=None, search=None):
    sql = ("SELECT p.*, r.name AS resource_name FROM policies p"
           " LEFT JOIN resources r ON r.id=p.resource_id WHERE 1=1")
    args = []
    if enabled is not None:
        sql += " AND p.enabled=?"; args.append(1 if enabled else 0)
    if resource_id is not None:
        sql += " AND (p.resource_id=? OR p.resource_id IS NULL)"
        args.append(resource_id)
    if search:
        sql += " AND p.name LIKE ?"; args.append(f"%{search}%")
    sql += " ORDER BY p.name"
    return [dict(r) for r in conn.execute(sql, args)]


def update_policy(conn, policy_id, name, **fields):
    if get_policy(conn, policy_id) is None:
        raise ValueError("policy not found")
    name = (name or "").strip()
    if not name:
        raise ValueError("policy name is required")
    min_trust = fields.get("min_trust", "untrusted")
    if min_trust not in idmod.TRUST_LEVELS:
        raise ValueError("invalid min_trust")
    nets = parse_networks(fields.get("allowed_networks", "office,vpn,home"))
    try:
        max_risk = int(fields.get("max_risk", 70))
    except (TypeError, ValueError):
        raise ValueError("max_risk must be a number 0-100")
    if not 0 <= max_risk <= 100:
        raise ValueError("max_risk must be between 0 and 100")
    resource_id = fields.get("resource_id")
    if resource_id is not None and idmod.get_resource(conn, resource_id) is None:
        raise ValueError("resource not found")
    if conn.execute("SELECT 1 FROM policies WHERE name=? AND id<>?",
                    (name, policy_id)).fetchone():
        raise ValueError(f"policy already exists: {name}")
    conn.execute(
        "UPDATE policies SET name=?, resource_id=?, target_group=?,"
        " require_mfa=?, require_compliant_device=?, min_trust=?,"
        " allowed_networks=?, max_risk=?, enabled=?, description=?,"
        " updated_at=? WHERE id=?",
        (name, resource_id, fields.get("target_group", "").strip(),
         _bool(fields.get("require_mfa")),
         _bool(fields.get("require_compliant_device")), min_trust,
         ",".join(nets), max_risk, _bool(fields.get("enabled", True)),
         fields.get("description", "").strip(), dbmod.now_iso(), policy_id))
    dbmod.audit(conn, "policy_updated", name)
    conn.commit()


def delete_policy(conn, policy_id):
    policy = get_policy(conn, policy_id)
    if policy is None:
        raise ValueError("policy not found")
    conn.execute("DELETE FROM policies WHERE id=?", (policy_id,))
    dbmod.audit(conn, "policy_deleted", policy["name"])
    conn.commit()


def applicable_policies(conn, identity, resource):
    """Enabled policies for this resource (or all) and group (or all).

    Resource-specific policies come first, then global ones; the strictest
    applicable policy wins in evaluate().
    """
    rows = list_policies(conn, enabled=True)
    out = []
    for p in rows:
        if p["resource_id"] is not None and p["resource_id"] != resource["id"]:
            continue
        group = (p["target_group"] or "").strip().lower()
        if group and group not in (identity["department"].lower(),
                                   identity["role"].lower()):
            continue
        out.append(p)
    out.sort(key=lambda p: (p["resource_id"] is None, p["name"]))
    return out


def compute_risk(identity, device, resource, network, mfa_verified):
    """Contextual 0-100 risk score for one access attempt."""
    score = idmod.identity_risk(identity) // 2
    score += idmod.device_risk(device) // 2
    score += NETWORK_RISK.get(network, 15)
    score += idmod.SENSITIVITY_RANK[resource["sensitivity"]] * 5
    if not mfa_verified:
        score += 10
    return max(0, min(100, score))


def evaluate(conn, identity_id, resource_id, device_id=None,
             network="office", mfa_verified=False, record=True,
             create_session=False):
    """Evaluate one access attempt. Returns a decision dict.

    Hard failures deny; a missing MFA that a policy requires (or that a
    medium-risk attempt needs) returns step_up_mfa instead of allow.
    """
    identity = idmod.get_identity(conn, identity_id)
    if identity is None:
        raise ValueError("identity not found")
    resource = idmod.get_resource(conn, resource_id)
    if resource is None:
        raise ValueError("resource not found")
    device = None
    if device_id is not None:
        device = idmod.get_device(conn, device_id)
        if device is None:
            raise ValueError("device not found")
    network = (network or "office").strip().lower()
    if network not in NETWORKS:
        raise ValueError(f"network must be one of: {', '.join(NETWORKS)}")
    mfa_verified = bool(_bool(mfa_verified))
    risk = compute_risk(identity, device, resource, network, mfa_verified)
    policies = applicable_policies(conn, identity, resource)
    deny, step_up, notes = [], [], []

    if identity["status"] != "active":
        deny.append(f"identity is {identity['status']}")
    if resource["status"] != "active":
        deny.append(f"resource is {resource['status']}")
    if device is not None and device["status"] == "blocked":
        deny.append("device is blocked")
    if device is not None and device["identity_id"] not in (None, identity_id):
        deny.append("device belongs to another identity")
    if not policies:
        notes.append("no enabled policy applies; default zero-trust checks used")
        if resource["sensitivity"] in ("confidential", "restricted") \
                and not mfa_verified:
            step_up.append("sensitive resource requires MFA (default policy)")

    for p in policies:
        tag = p["name"]
        if network not in parse_networks(p["allowed_networks"]):
            deny.append(f"[{tag}] network '{network}' is not allowed")
        if risk > p["max_risk"]:
            deny.append(f"[{tag}] risk score {risk} exceeds max {p['max_risk']}")
        if p["require_compliant_device"]:
            if device is None:
                deny.append(f"[{tag}] a compliant device is required, none given")
            elif not device["compliant"]:
                deny.append(f"[{tag}] device is not compliant "
                            "(encryption/antivirus/patching)")
        if device is not None and idmod.TRUST_RANK[device["trust_level"]] \
                < idmod.TRUST_RANK[p["min_trust"]]:
            deny.append(f"[{tag}] device trust '{device['trust_level']}' is "
                        f"below required '{p['min_trust']}'")
        if p["min_trust"] != "untrusted" and device is None:
            deny.append(f"[{tag}] a {p['min_trust']} device is required, none given")
        if p["require_mfa"] and not mfa_verified:
            if not identity["mfa_enrolled"]:
                deny.append(f"[{tag}] MFA required but identity is not enrolled")
            else:
                step_up.append(f"[{tag}] MFA required but not verified yet")

    if not deny and not step_up and risk >= 60 and not mfa_verified \
            and identity["mfa_enrolled"]:
        step_up.append(f"medium/high risk score {risk}: step-up MFA required")

    if deny:
        decision, reasons = "deny", deny + step_up + notes
    elif step_up:
        decision, reasons = "step_up_mfa", step_up + notes
    else:
        decision = "allow"
        reasons = notes + [f"all {len(policies)} applicable polic"
                           f"{'y' if len(policies) == 1 else 'ies'} passed; "
                           f"risk score {risk}"]
    result = {
        "decision": decision, "risk_score": risk, "reasons": reasons,
        "identity": identity["username"], "resource": resource["name"],
        "device": device["name"] if device else "",
        "network": network, "mfa_verified": mfa_verified,
        "policies": [p["name"] for p in policies],
    }
    if record:
        cur = conn.execute(
            "INSERT INTO evaluations(identity_id, device_id, resource_id,"
            " decision, risk_score, network, mfa_verified, reasons,"
            " policy_name, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (identity_id, device_id, resource_id, decision, risk, network,
             1 if mfa_verified else 0, "; ".join(reasons),
             ", ".join(result["policies"]), dbmod.now_iso()))
        result["evaluation_id"] = cur.lastrowid
        dbmod.audit(conn, "access_evaluated",
                    f"{identity['username']} -> {resource['name']}: {decision}"
                    f" (risk {risk})")
        if create_session and decision == "allow":
            import requests_workflow as reqmod
            result["session_id"] = reqmod.create_session(
                conn, identity_id, resource_id, device_id=device_id,
                network=network, risk_score=risk, commit=False)
        conn.commit()
    return result


def list_evaluations(conn, decision=None, limit=100):
    sql = ("SELECT e.*, i.username, r.name AS resource_name,"
           " d.name AS device_name FROM evaluations e"
           " LEFT JOIN identities i ON i.id=e.identity_id"
           " LEFT JOIN resources r ON r.id=e.resource_id"
           " LEFT JOIN devices d ON d.id=e.device_id WHERE 1=1")
    args = []
    if decision:
        sql += " AND e.decision=?"; args.append(decision)
    sql += " ORDER BY e.id DESC LIMIT ?"; args.append(int(limit))
    return [dict(r) for r in conn.execute(sql, args)]
