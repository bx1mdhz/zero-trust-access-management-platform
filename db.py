"""SQLite storage: identities, devices, resources, policies, access
requests, evaluations, sessions and an audit log.

Offline planning/audit tool for your own organisation. No real identity
provider is contacted and no real access is granted or revoked.
"""
import os
import sqlite3
from datetime import datetime, timezone

DEFAULT_DB = os.environ.get(
    "ZERO_TRUST_DB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "zero_trust.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS identities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    full_name TEXT DEFAULT '',
    email TEXT DEFAULT '',
    department TEXT DEFAULT '',
    role TEXT NOT NULL DEFAULT 'employee',
    status TEXT NOT NULL DEFAULT 'active',
    mfa_enrolled INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'low',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identity_id INTEGER REFERENCES identities(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    device_type TEXT NOT NULL DEFAULT 'laptop',
    os TEXT DEFAULT '',
    trust_level TEXT NOT NULL DEFAULT 'untrusted',
    compliant INTEGER NOT NULL DEFAULT 0,
    disk_encrypted INTEGER NOT NULL DEFAULT 0,
    antivirus INTEGER NOT NULL DEFAULT 0,
    os_patched INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    last_seen TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS resources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    resource_type TEXT NOT NULL DEFAULT 'application',
    sensitivity TEXT NOT NULL DEFAULT 'internal',
    owner TEXT DEFAULT '',
    description TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    resource_id INTEGER REFERENCES resources(id) ON DELETE CASCADE,
    target_group TEXT DEFAULT '',
    require_mfa INTEGER NOT NULL DEFAULT 1,
    require_compliant_device INTEGER NOT NULL DEFAULT 0,
    min_trust TEXT NOT NULL DEFAULT 'untrusted',
    allowed_networks TEXT NOT NULL DEFAULT 'office,vpn,home',
    max_risk INTEGER NOT NULL DEFAULT 70,
    enabled INTEGER NOT NULL DEFAULT 1,
    description TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS access_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identity_id INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    resource_id INTEGER NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
    justification TEXT DEFAULT '',
    duration_days INTEGER NOT NULL DEFAULT 30,
    status TEXT NOT NULL DEFAULT 'pending',
    approver TEXT DEFAULT '',
    decision_note TEXT DEFAULT '',
    requested_at TEXT NOT NULL,
    decided_at TEXT DEFAULT '',
    expires_date TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS evaluations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identity_id INTEGER REFERENCES identities(id) ON DELETE SET NULL,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    resource_id INTEGER REFERENCES resources(id) ON DELETE SET NULL,
    decision TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    network TEXT DEFAULT '',
    mfa_verified INTEGER NOT NULL DEFAULT 0,
    reasons TEXT DEFAULT '',
    policy_name TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identity_id INTEGER REFERENCES identities(id) ON DELETE SET NULL,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    resource_id INTEGER REFERENCES resources(id) ON DELETE SET NULL,
    network TEXT DEFAULT '',
    risk_score INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    started_at TEXT NOT NULL,
    expires_at TEXT DEFAULT '',
    revoked_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT DEFAULT ''
);
"""

TABLES = ("sessions", "evaluations", "access_requests", "policies",
          "devices", "resources", "identities", "audit_log")


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_db(path=None):
    conn = sqlite3.connect(path or DEFAULT_DB)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    init_db(conn)
    return conn


def init_db(conn):
    conn.executescript(SCHEMA)
    conn.commit()


def audit(conn, action, detail=""):
    conn.execute("INSERT INTO audit_log(ts, action, detail) VALUES (?,?,?)",
                 (now_iso(), action, detail))


def recent_audit(conn, limit=20):
    rows = conn.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def clear_all(conn):
    for table in TABLES:
        conn.execute(f"DELETE FROM {table}")
    conn.commit()
