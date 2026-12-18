"""Access requests with an approval workflow, plus recorded sessions."""
from datetime import date, timedelta

import db as dbmod
import identities as idmod

REQUEST_STATUSES = ("pending", "approved", "denied", "expired", "revoked")
SESSION_STATUSES = ("active", "revoked", "expired")


def create_request(conn, identity_id, resource_id, justification="",
                   duration_days=30, today=None):
    identity = idmod.get_identity(conn, identity_id)
    if identity is None:
        raise ValueError("identity not found")
    if idmod.get_resource(conn, resource_id) is None:
        raise ValueError("resource not found")
    if identity["status"] != "active":
        raise ValueError("only active identities can request access")
    try:
        duration_days = int(duration_days)
    except (TypeError, ValueError):
        raise ValueError("duration_days must be a number")
    if not 1 <= duration_days <= 365:
        raise ValueError("duration_days must be between 1 and 365")
    if not (justification or "").strip():
        raise ValueError("justification is required (zero trust: say why)")
    duplicate = conn.execute(
        "SELECT 1 FROM access_requests WHERE identity_id=? AND resource_id=?"
        " AND status IN ('pending','approved')",
        (identity_id, resource_id)).fetchone()
    if duplicate:
        raise ValueError("a pending/approved request already exists for "
                         "this identity and resource")
    cur = conn.execute(
        "INSERT INTO access_requests(identity_id, resource_id, justification,"
        " duration_days, status, requested_at) VALUES (?,?,?,?, 'pending', ?)",
        (identity_id, resource_id, justification.strip(), duration_days,
         today or dbmod.now_iso()))
    dbmod.audit(conn, "access_requested",
                f"{identity['username']} -> resource {resource_id}")
    conn.commit()
    return cur.lastrowid


def get_request(conn, request_id):
    row = conn.execute(
        "SELECT a.*, i.username, r.name AS resource_name,"
        " r.sensitivity FROM access_requests a"
        " JOIN identities i ON i.id=a.identity_id"
        " JOIN resources r ON r.id=a.resource_id WHERE a.id=?",
        (request_id,)).fetchone()
    return dict(row) if row else None


def list_requests(conn, status=None, identity_id=None):
    sql = ("SELECT a.*, i.username, r.name AS resource_name,"
           " r.sensitivity FROM access_requests a"
           " JOIN identities i ON i.id=a.identity_id"
           " JOIN resources r ON r.id=a.resource_id WHERE 1=1")
    args = []
    if status:
        sql += " AND a.status=?"; args.append(status)
    if identity_id is not None:
        sql += " AND a.identity_id=?"; args.append(identity_id)
    sql += " ORDER BY a.id DESC"
    return [dict(r) for r in conn.execute(sql, args)]


def _decide(conn, request_id, approver, note, new_status, today):
    req = get_request(conn, request_id)
    if req is None:
        raise ValueError("request not found")
    if req["status"] != "pending":
        raise ValueError(f"request is already {req['status']}")
    approver = (approver or "").strip()
    if not approver:
        raise ValueError("approver is required")
    if approver.lower() == req["username"].lower():
        raise ValueError("requester cannot approve their own request")
    today = today or date.today().isoformat()
    expires = ""
    if new_status == "approved":
        expires = (date.fromisoformat(today[:10])
                   + timedelta(days=req["duration_days"])).isoformat()
    conn.execute(
        "UPDATE access_requests SET status=?, approver=?, decision_note=?,"
        " decided_at=?, expires_date=? WHERE id=?",
        (new_status, approver, (note or "").strip(), today, expires,
         request_id))
    dbmod.audit(conn, f"access_{new_status}",
                f"request {request_id} by {approver}")
    conn.commit()
    return get_request(conn, request_id)


def approve_request(conn, request_id, approver, note="", today=None):
    return _decide(conn, request_id, approver, note, "approved", today)


def deny_request(conn, request_id, approver, note="", today=None):
    return _decide(conn, request_id, approver, note, "denied", today)


def revoke_request(conn, request_id, approver=""):
    req = get_request(conn, request_id)
    if req is None:
        raise ValueError("request not found")
    if req["status"] != "approved":
        raise ValueError("only approved requests can be revoked")
    conn.execute("UPDATE access_requests SET status='revoked' WHERE id=?",
                 (request_id,))
    dbmod.audit(conn, "access_revoked", f"request {request_id} by {approver}")
    conn.commit()
    return get_request(conn, request_id)


def expire_requests(conn, today):
    """Mark approved requests past their expiry date as expired."""
    cur = conn.execute(
        "UPDATE access_requests SET status='expired'"
        " WHERE status='approved' AND expires_date<>'' AND expires_date<?",
        (today,))
    if cur.rowcount:
        dbmod.audit(conn, "access_expired", f"{cur.rowcount} request(s)")
    conn.commit()
    return cur.rowcount


def has_approved_access(conn, identity_id, resource_id, today):
    row = conn.execute(
        "SELECT 1 FROM access_requests WHERE identity_id=? AND resource_id=?"
        " AND status='approved' AND (expires_date='' OR expires_date>=?)",
        (identity_id, resource_id, today)).fetchone()
    return row is not None


# --- sessions -------------------------------------------------------------

def create_session(conn, identity_id, resource_id, device_id=None,
                   network="office", risk_score=0, hours=8, commit=True):
    if idmod.get_identity(conn, identity_id) is None:
        raise ValueError("identity not found")
    if idmod.get_resource(conn, resource_id) is None:
        raise ValueError("resource not found")
    from datetime import datetime, timezone
    start = datetime.now(timezone.utc)
    expires = start + timedelta(hours=int(hours))
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    cur = conn.execute(
        "INSERT INTO sessions(identity_id, device_id, resource_id, network,"
        " risk_score, status, started_at, expires_at)"
        " VALUES (?,?,?,?,?,'active',?,?)",
        (identity_id, device_id, resource_id, network, int(risk_score),
         start.strftime(fmt), expires.strftime(fmt)))
    dbmod.audit(conn, "session_started",
                f"identity {identity_id} -> resource {resource_id}")
    if commit:
        conn.commit()
    return cur.lastrowid


def list_sessions(conn, status=None, limit=100):
    sql = ("SELECT s.*, i.username, r.name AS resource_name,"
           " d.name AS device_name FROM sessions s"
           " LEFT JOIN identities i ON i.id=s.identity_id"
           " LEFT JOIN resources r ON r.id=s.resource_id"
           " LEFT JOIN devices d ON d.id=s.device_id WHERE 1=1")
    args = []
    if status:
        sql += " AND s.status=?"; args.append(status)
    sql += " ORDER BY s.id DESC LIMIT ?"; args.append(int(limit))
    return [dict(r) for r in conn.execute(sql, args)]


def revoke_session(conn, session_id):
    row = conn.execute("SELECT status FROM sessions WHERE id=?",
                       (session_id,)).fetchone()
    if row is None:
        raise ValueError("session not found")
    if row[0] != "active":
        raise ValueError(f"session is already {row[0]}")
    conn.execute(
        "UPDATE sessions SET status='revoked', revoked_at=? WHERE id=?",
        (dbmod.now_iso(), session_id))
    dbmod.audit(conn, "session_revoked", f"session {session_id}")
    conn.commit()


def revoke_all_sessions(conn, identity_id):
    cur = conn.execute(
        "UPDATE sessions SET status='revoked', revoked_at=?"
        " WHERE identity_id=? AND status='active'",
        (dbmod.now_iso(), identity_id))
    dbmod.audit(conn, "sessions_revoked_all",
                f"identity {identity_id}: {cur.rowcount}")
    conn.commit()
    return cur.rowcount
