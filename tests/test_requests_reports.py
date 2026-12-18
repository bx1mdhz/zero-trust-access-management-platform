import pytest

import identities as idmod
import reports as rep
import requests_workflow as reqmod
from conftest import TODAY


def test_create_request(conn, user_id, resource_id):
    rid = reqmod.create_request(conn, user_id, resource_id, "need it", 30,
                                today=TODAY)
    req = reqmod.get_request(conn, rid)
    assert req["status"] == "pending"
    assert req["username"] == "alice"


def test_request_validation(conn, user_id, resource_id):
    with pytest.raises(ValueError):
        reqmod.create_request(conn, user_id, resource_id, "", 30)
    with pytest.raises(ValueError):
        reqmod.create_request(conn, user_id, resource_id, "x", 0)
    with pytest.raises(ValueError):
        reqmod.create_request(conn, user_id, resource_id, "x", 999)
    with pytest.raises(ValueError):
        reqmod.create_request(conn, 999, resource_id, "x", 30)
    with pytest.raises(ValueError):
        reqmod.create_request(conn, user_id, 999, "x", 30)


def test_request_duplicate_blocked(conn, user_id, resource_id):
    reqmod.create_request(conn, user_id, resource_id, "need it", 30)
    with pytest.raises(ValueError):
        reqmod.create_request(conn, user_id, resource_id, "again", 30)


def test_disabled_identity_cannot_request(conn, resource_id):
    disabled = idmod.add_identity(conn, "gone", status="disabled")
    with pytest.raises(ValueError):
        reqmod.create_request(conn, disabled, resource_id, "x", 30)


def test_approve_sets_expiry(conn, user_id, resource_id):
    rid = reqmod.create_request(conn, user_id, resource_id, "need it", 30,
                                today=TODAY)
    req = reqmod.approve_request(conn, rid, "boss", today=TODAY)
    assert req["status"] == "approved"
    assert req["expires_date"] == "2027-01-16"
    assert reqmod.has_approved_access(conn, user_id, resource_id, TODAY)
    assert not reqmod.has_approved_access(conn, user_id, resource_id,
                                          "2027-02-01")


def test_self_approval_blocked(conn, user_id, resource_id):
    rid = reqmod.create_request(conn, user_id, resource_id, "need it", 30)
    with pytest.raises(ValueError):
        reqmod.approve_request(conn, rid, "alice")
    with pytest.raises(ValueError):
        reqmod.approve_request(conn, rid, "")


def test_deny_and_double_decide(conn, user_id, resource_id):
    rid = reqmod.create_request(conn, user_id, resource_id, "need it", 30)
    req = reqmod.deny_request(conn, rid, "boss", "no")
    assert req["status"] == "denied"
    with pytest.raises(ValueError):
        reqmod.approve_request(conn, rid, "boss")


def test_revoke_approved(conn, user_id, resource_id):
    rid = reqmod.create_request(conn, user_id, resource_id, "need it", 30,
                                today=TODAY)
    with pytest.raises(ValueError):
        reqmod.revoke_request(conn, rid)  # still pending
    reqmod.approve_request(conn, rid, "boss", today=TODAY)
    assert reqmod.revoke_request(conn, rid, "boss")["status"] == "revoked"


def test_expire_requests(conn, user_id, resource_id):
    rid = reqmod.create_request(conn, user_id, resource_id, "need it", 7,
                                today=TODAY)
    reqmod.approve_request(conn, rid, "boss", today=TODAY)
    assert reqmod.expire_requests(conn, TODAY) == 0
    assert reqmod.expire_requests(conn, "2027-01-01") == 1
    assert reqmod.get_request(conn, rid)["status"] == "expired"


def test_list_requests_filter(demo_conn):
    assert len(reqmod.list_requests(demo_conn)) == 5
    assert len(reqmod.list_requests(demo_conn, status="pending")) == 2
    assert len(reqmod.list_requests(demo_conn, status="approved")) == 2
    assert len(reqmod.list_requests(demo_conn, status="denied")) == 1


def test_session_lifecycle(conn, user_id, device_id, resource_id):
    sid = reqmod.create_session(conn, user_id, resource_id,
                                device_id=device_id, network="office",
                                risk_score=10)
    assert len(reqmod.list_sessions(conn, status="active")) == 1
    reqmod.revoke_session(conn, sid)
    assert reqmod.list_sessions(conn, status="active") == []
    with pytest.raises(ValueError):
        reqmod.revoke_session(conn, sid)
    with pytest.raises(ValueError):
        reqmod.revoke_session(conn, 999)


def test_revoke_all_sessions(conn, user_id, resource_id):
    reqmod.create_session(conn, user_id, resource_id)
    reqmod.create_session(conn, user_id, resource_id)
    assert reqmod.revoke_all_sessions(conn, user_id) == 2
    assert reqmod.revoke_all_sessions(conn, user_id) == 0


def test_session_validation(conn, user_id, resource_id):
    with pytest.raises(ValueError):
        reqmod.create_session(conn, 999, resource_id)
    with pytest.raises(ValueError):
        reqmod.create_session(conn, user_id, 999)


@pytest.mark.parametrize("builder,needle", [
    ("identities_csv", "sara.admin"),
    ("devices_csv", "DEMO-LT-SARA"),
    ("resources_csv", "DEMO Finance ERP"),
    ("policies_csv", "DEMO Baseline MFA"),
    ("requests_csv", "omar.dev"),
    ("evaluations_csv", "decision"),
    ("sessions_csv", "sara.admin"),
])
def test_csv_reports(demo_conn, builder, needle):
    body = getattr(rep, builder)(demo_conn)
    assert needle in body
    assert body.count("\n") >= 2


def test_markdown_report(demo_conn):
    body = rep.markdown_report(demo_conn, TODAY)
    assert "# Zero-Trust Access Management Report" in body
    assert "DEMO Finance ERP strict" in body
    assert "KADIM Mohamed" in body
    assert "no real" in body.lower()


def test_findings_demo(demo_conn):
    found = rep.findings(demo_conn)
    text = " ".join(found)
    assert "no MFA" in text
    assert "not compliant" in text
    assert "waiting for approval" in text


def test_findings_empty(conn):
    assert rep.findings(conn) == []
