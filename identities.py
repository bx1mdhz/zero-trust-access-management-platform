"""Identities, devices and resources: CRUD, validation and risk scoring."""
import db as dbmod

ROLES = ("employee", "manager", "admin", "contractor", "service")
IDENTITY_STATUSES = ("active", "suspended", "disabled")
RISK_LEVELS = ("low", "medium", "high", "critical")
DEVICE_TYPES = ("laptop", "desktop", "phone", "tablet", "server", "other")
TRUST_LEVELS = ("untrusted", "managed", "trusted")
DEVICE_STATUSES = ("active", "blocked", "retired")
RESOURCE_TYPES = ("application", "database", "server", "network",
                  "file-share", "saas", "other")
SENSITIVITIES = ("public", "internal", "confidential", "restricted")
RESOURCE_STATUSES = ("active", "disabled", "retired")

TRUST_RANK = {name: i for i, name in enumerate(TRUST_LEVELS)}
SENSITIVITY_RANK = {name: i for i, name in enumerate(SENSITIVITIES)}
RISK_BASE = {"low": 5, "medium": 25, "high": 50, "critical": 75}


def _check(value, allowed, label):
    if value not in allowed:
        raise ValueError(f"{label} must be one of: {', '.join(allowed)}")
    return value


def _bool(value):
    return 1 if value in (1, True, "1", "on", "yes", "true") else 0


# --- identities -----------------------------------------------------------

def add_identity(conn, username, full_name="", email="", department="",
                 role="employee", status="active", mfa_enrolled=False,
                 risk_level="low"):
    username = (username or "").strip()
    if not username:
        raise ValueError("username is required")
    _check(role, ROLES, "role")
    _check(status, IDENTITY_STATUSES, "status")
    _check(risk_level, RISK_LEVELS, "risk_level")
    if conn.execute("SELECT 1 FROM identities WHERE username=?",
                    (username,)).fetchone():
        raise ValueError(f"username already exists: {username}")
    now = dbmod.now_iso()
    cur = conn.execute(
        "INSERT INTO identities(username, full_name, email, department, role,"
        " status, mfa_enrolled, risk_level, created_at, updated_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)",
        (username, full_name.strip(), email.strip(), department.strip(), role,
         status, _bool(mfa_enrolled), risk_level, now, now))
    dbmod.audit(conn, "identity_added", username)
    conn.commit()
    return cur.lastrowid


def get_identity(conn, identity_id):
    row = conn.execute("SELECT * FROM identities WHERE id=?",
                       (identity_id,)).fetchone()
    return dict(row) if row else None


def get_identity_by_username(conn, username):
    row = conn.execute("SELECT * FROM identities WHERE username=?",
                       ((username or "").strip(),)).fetchone()
    return dict(row) if row else None


def list_identities(conn, status=None, department=None, search=None):
    sql, args = "SELECT * FROM identities WHERE 1=1", []
    if status:
        sql += " AND status=?"; args.append(status)
    if department:
        sql += " AND department=?"; args.append(department)
    if search:
        sql += " AND (username LIKE ? OR full_name LIKE ? OR email LIKE ?)"
        args += [f"%{search}%"] * 3
    sql += " ORDER BY username"
    return [dict(r) for r in conn.execute(sql, args)]


def update_identity(conn, identity_id, username, **fields):
    if get_identity(conn, identity_id) is None:
        raise ValueError("identity not found")
    username = (username or "").strip()
    if not username:
        raise ValueError("username is required")
    role = _check(fields.get("role", "employee"), ROLES, "role")
    status = _check(fields.get("status", "active"), IDENTITY_STATUSES, "status")
    risk = _check(fields.get("risk_level", "low"), RISK_LEVELS, "risk_level")
    clash = conn.execute(
        "SELECT 1 FROM identities WHERE username=? AND id<>?",
        (username, identity_id)).fetchone()
    if clash:
        raise ValueError(f"username already exists: {username}")
    conn.execute(
        "UPDATE identities SET username=?, full_name=?, email=?, department=?,"
        " role=?, status=?, mfa_enrolled=?, risk_level=?, updated_at=?"
        " WHERE id=?",
        (username, fields.get("full_name", "").strip(),
         fields.get("email", "").strip(), fields.get("department", "").strip(),
         role, status, _bool(fields.get("mfa_enrolled")), risk,
         dbmod.now_iso(), identity_id))
    dbmod.audit(conn, "identity_updated", username)
    conn.commit()


def delete_identity(conn, identity_id):
    ident = get_identity(conn, identity_id)
    if ident is None:
        raise ValueError("identity not found")
    conn.execute("DELETE FROM identities WHERE id=?", (identity_id,))
    dbmod.audit(conn, "identity_deleted", ident["username"])
    conn.commit()


def identity_risk(identity):
    """0-100 risk from the identity record alone."""
    score = RISK_BASE.get(identity["risk_level"], 25)
    if not identity["mfa_enrolled"]:
        score += 15
    if identity["role"] == "admin":
        score += 10
    if identity["role"] == "contractor":
        score += 10
    if identity["status"] != "active":
        score += 20
    return min(100, score)


# --- devices --------------------------------------------------------------

def device_compliance(device):
    """Compliance is derived: encrypted + antivirus + patched."""
    return bool(device["disk_encrypted"] and device["antivirus"]
                and device["os_patched"])


def add_device(conn, name, identity_id=None, device_type="laptop", os="",
               trust_level="untrusted", disk_encrypted=False,
               antivirus=False, os_patched=False, status="active",
               last_seen=""):
    name = (name or "").strip()
    if not name:
        raise ValueError("device name is required")
    _check(device_type, DEVICE_TYPES, "device_type")
    _check(trust_level, TRUST_LEVELS, "trust_level")
    _check(status, DEVICE_STATUSES, "status")
    if identity_id is not None and get_identity(conn, identity_id) is None:
        raise ValueError("identity not found")
    enc, av, patched = _bool(disk_encrypted), _bool(antivirus), _bool(os_patched)
    compliant = 1 if (enc and av and patched) else 0
    now = dbmod.now_iso()
    cur = conn.execute(
        "INSERT INTO devices(identity_id, name, device_type, os, trust_level,"
        " compliant, disk_encrypted, antivirus, os_patched, status, last_seen,"
        " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (identity_id, name, device_type, os.strip(), trust_level, compliant,
         enc, av, patched, status, last_seen, now, now))
    dbmod.audit(conn, "device_added", name)
    conn.commit()
    return cur.lastrowid


def get_device(conn, device_id):
    row = conn.execute(
        "SELECT d.*, i.username AS owner FROM devices d"
        " LEFT JOIN identities i ON i.id=d.identity_id WHERE d.id=?",
        (device_id,)).fetchone()
    return dict(row) if row else None


def list_devices(conn, identity_id=None, trust_level=None, compliant=None,
                 search=None):
    sql = ("SELECT d.*, i.username AS owner FROM devices d"
           " LEFT JOIN identities i ON i.id=d.identity_id WHERE 1=1")
    args = []
    if identity_id is not None:
        sql += " AND d.identity_id=?"; args.append(identity_id)
    if trust_level:
        sql += " AND d.trust_level=?"; args.append(trust_level)
    if compliant is not None:
        sql += " AND d.compliant=?"; args.append(1 if compliant else 0)
    if search:
        sql += " AND d.name LIKE ?"; args.append(f"%{search}%")
    sql += " ORDER BY d.name"
    return [dict(r) for r in conn.execute(sql, args)]


def update_device(conn, device_id, name, **fields):
    if get_device(conn, device_id) is None:
        raise ValueError("device not found")
    name = (name or "").strip()
    if not name:
        raise ValueError("device name is required")
    dtype = _check(fields.get("device_type", "laptop"), DEVICE_TYPES, "device_type")
    trust = _check(fields.get("trust_level", "untrusted"), TRUST_LEVELS, "trust_level")
    status = _check(fields.get("status", "active"), DEVICE_STATUSES, "status")
    identity_id = fields.get("identity_id")
    if identity_id is not None and get_identity(conn, identity_id) is None:
        raise ValueError("identity not found")
    enc = _bool(fields.get("disk_encrypted"))
    av = _bool(fields.get("antivirus"))
    patched = _bool(fields.get("os_patched"))
    conn.execute(
        "UPDATE devices SET identity_id=?, name=?, device_type=?, os=?,"
        " trust_level=?, compliant=?, disk_encrypted=?, antivirus=?,"
        " os_patched=?, status=?, last_seen=?, updated_at=? WHERE id=?",
        (identity_id, name, dtype, fields.get("os", "").strip(), trust,
         1 if (enc and av and patched) else 0, enc, av, patched, status,
         fields.get("last_seen", ""), dbmod.now_iso(), device_id))
    dbmod.audit(conn, "device_updated", name)
    conn.commit()


def delete_device(conn, device_id):
    device = get_device(conn, device_id)
    if device is None:
        raise ValueError("device not found")
    conn.execute("DELETE FROM devices WHERE id=?", (device_id,))
    dbmod.audit(conn, "device_deleted", device["name"])
    conn.commit()


def device_risk(device):
    """0-100 risk from the device record alone (None device = unknown)."""
    if device is None:
        return 40
    score = {"trusted": 0, "managed": 10, "untrusted": 30}[device["trust_level"]]
    if not device["disk_encrypted"]:
        score += 20
    if not device["antivirus"]:
        score += 15
    if not device["os_patched"]:
        score += 15
    if device["status"] == "blocked":
        score += 40
    return min(100, score)


# --- resources ------------------------------------------------------------

def add_resource(conn, name, resource_type="application",
                 sensitivity="internal", owner="", description="",
                 status="active"):
    name = (name or "").strip()
    if not name:
        raise ValueError("resource name is required")
    _check(resource_type, RESOURCE_TYPES, "resource_type")
    _check(sensitivity, SENSITIVITIES, "sensitivity")
    _check(status, RESOURCE_STATUSES, "status")
    if conn.execute("SELECT 1 FROM resources WHERE name=?", (name,)).fetchone():
        raise ValueError(f"resource already exists: {name}")
    now = dbmod.now_iso()
    cur = conn.execute(
        "INSERT INTO resources(name, resource_type, sensitivity, owner,"
        " description, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
        (name, resource_type, sensitivity, owner.strip(), description.strip(),
         status, now, now))
    dbmod.audit(conn, "resource_added", name)
    conn.commit()
    return cur.lastrowid


def get_resource(conn, resource_id):
    row = conn.execute("SELECT * FROM resources WHERE id=?",
                       (resource_id,)).fetchone()
    return dict(row) if row else None


def get_resource_by_name(conn, name):
    row = conn.execute("SELECT * FROM resources WHERE name=?",
                       ((name or "").strip(),)).fetchone()
    return dict(row) if row else None


def list_resources(conn, sensitivity=None, status=None, search=None):
    sql, args = "SELECT * FROM resources WHERE 1=1", []
    if sensitivity:
        sql += " AND sensitivity=?"; args.append(sensitivity)
    if status:
        sql += " AND status=?"; args.append(status)
    if search:
        sql += " AND name LIKE ?"; args.append(f"%{search}%")
    sql += " ORDER BY name"
    return [dict(r) for r in conn.execute(sql, args)]


def update_resource(conn, resource_id, name, **fields):
    if get_resource(conn, resource_id) is None:
        raise ValueError("resource not found")
    name = (name or "").strip()
    if not name:
        raise ValueError("resource name is required")
    rtype = _check(fields.get("resource_type", "application"),
                   RESOURCE_TYPES, "resource_type")
    sens = _check(fields.get("sensitivity", "internal"),
                  SENSITIVITIES, "sensitivity")
    status = _check(fields.get("status", "active"), RESOURCE_STATUSES, "status")
    if conn.execute("SELECT 1 FROM resources WHERE name=? AND id<>?",
                    (name, resource_id)).fetchone():
        raise ValueError(f"resource already exists: {name}")
    conn.execute(
        "UPDATE resources SET name=?, resource_type=?, sensitivity=?, owner=?,"
        " description=?, status=?, updated_at=? WHERE id=?",
        (name, rtype, sens, fields.get("owner", "").strip(),
         fields.get("description", "").strip(), status, dbmod.now_iso(),
         resource_id))
    dbmod.audit(conn, "resource_updated", name)
    conn.commit()


def delete_resource(conn, resource_id):
    resource = get_resource(conn, resource_id)
    if resource is None:
        raise ValueError("resource not found")
    conn.execute("DELETE FROM resources WHERE id=?", (resource_id,))
    dbmod.audit(conn, "resource_deleted", resource["name"])
    conn.commit()


def dashboard_metrics(conn, today):
    def count(sql, args=()):
        return conn.execute(sql, args).fetchone()[0]
    decisions = {r[0]: r[1] for r in conn.execute(
        "SELECT decision, COUNT(*) FROM evaluations GROUP BY decision")}
    return {
        "identities": count("SELECT COUNT(*) FROM identities"),
        "active_identities": count(
            "SELECT COUNT(*) FROM identities WHERE status='active'"),
        "no_mfa": count("SELECT COUNT(*) FROM identities"
                        " WHERE status='active' AND mfa_enrolled=0"),
        "high_risk_identities": count(
            "SELECT COUNT(*) FROM identities"
            " WHERE risk_level IN ('high','critical')"),
        "devices": count("SELECT COUNT(*) FROM devices"),
        "compliant_devices": count(
            "SELECT COUNT(*) FROM devices WHERE compliant=1"),
        "untrusted_devices": count(
            "SELECT COUNT(*) FROM devices WHERE trust_level='untrusted'"),
        "resources": count("SELECT COUNT(*) FROM resources"),
        "restricted_resources": count(
            "SELECT COUNT(*) FROM resources WHERE sensitivity='restricted'"),
        "policies": count("SELECT COUNT(*) FROM policies WHERE enabled=1"),
        "pending_requests": count(
            "SELECT COUNT(*) FROM access_requests WHERE status='pending'"),
        "active_sessions": count(
            "SELECT COUNT(*) FROM sessions WHERE status='active'"),
        "evaluations": count("SELECT COUNT(*) FROM evaluations"),
        "allowed": decisions.get("allow", 0),
        "denied": decisions.get("deny", 0),
        "step_up": decisions.get("step_up_mfa", 0),
        "today": today,
    }
