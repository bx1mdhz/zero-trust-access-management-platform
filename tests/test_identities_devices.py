import pytest

import db as dbmod
import identities as idmod
from conftest import TODAY


def test_add_and_get_identity(conn, user_id):
    ident = idmod.get_identity(conn, user_id)
    assert ident["username"] == "alice"
    assert ident["mfa_enrolled"] == 1


def test_identity_requires_username(conn):
    with pytest.raises(ValueError):
        idmod.add_identity(conn, "  ")


def test_identity_duplicate_username_rejected(conn, user_id):
    with pytest.raises(ValueError):
        idmod.add_identity(conn, "alice")


@pytest.mark.parametrize("field,value", [("role", "superuser"),
                                         ("status", "gone"),
                                         ("risk_level", "extreme")])
def test_identity_invalid_fields(conn, field, value):
    with pytest.raises(ValueError):
        idmod.add_identity(conn, "bob", **{field: value})


def test_identity_by_username(conn, user_id):
    assert idmod.get_identity_by_username(conn, "alice")["id"] == user_id
    assert idmod.get_identity_by_username(conn, "nobody") is None


def test_list_identities_filters(conn, user_id):
    idmod.add_identity(conn, "carol", department="HR", status="suspended")
    assert len(idmod.list_identities(conn)) == 2
    assert len(idmod.list_identities(conn, status="suspended")) == 1
    assert len(idmod.list_identities(conn, department="IT")) == 1
    assert len(idmod.list_identities(conn, search="ali")) == 1


def test_update_identity(conn, user_id):
    idmod.update_identity(conn, user_id, "alice2", department="Finance",
                          role="manager", mfa_enrolled=False,
                          risk_level="high")
    ident = idmod.get_identity(conn, user_id)
    assert ident["username"] == "alice2"
    assert ident["risk_level"] == "high"
    assert ident["mfa_enrolled"] == 0


def test_update_missing_identity(conn):
    with pytest.raises(ValueError):
        idmod.update_identity(conn, 999, "x")


def test_delete_identity(conn, user_id):
    idmod.delete_identity(conn, user_id)
    assert idmod.get_identity(conn, user_id) is None
    with pytest.raises(ValueError):
        idmod.delete_identity(conn, user_id)


def test_identity_risk_scoring(conn):
    low = {"risk_level": "low", "mfa_enrolled": 1, "role": "employee",
           "status": "active"}
    high = {"risk_level": "critical", "mfa_enrolled": 0, "role": "admin",
            "status": "disabled"}
    assert idmod.identity_risk(low) < 20
    assert idmod.identity_risk(high) == 100


def test_device_compliance_derived(conn, user_id):
    good = idmod.add_device(conn, "GOOD", identity_id=user_id,
                            disk_encrypted=True, antivirus=True,
                            os_patched=True)
    bad = idmod.add_device(conn, "BAD", identity_id=user_id,
                           disk_encrypted=True, antivirus=True,
                           os_patched=False)
    assert idmod.get_device(conn, good)["compliant"] == 1
    assert idmod.get_device(conn, bad)["compliant"] == 0
    assert idmod.device_compliance(idmod.get_device(conn, good))


def test_device_requires_name_and_valid_fields(conn):
    with pytest.raises(ValueError):
        idmod.add_device(conn, "")
    with pytest.raises(ValueError):
        idmod.add_device(conn, "X", trust_level="super-trusted")
    with pytest.raises(ValueError):
        idmod.add_device(conn, "X", identity_id=999)


def test_list_devices_filters(conn, device_id):
    idmod.add_device(conn, "PHONE", trust_level="untrusted")
    assert len(idmod.list_devices(conn)) == 2
    assert len(idmod.list_devices(conn, trust_level="trusted")) == 1
    assert len(idmod.list_devices(conn, compliant=True)) == 1
    assert len(idmod.list_devices(conn, compliant=False)) == 1
    assert idmod.list_devices(conn)[0]["owner"] in ("alice", None)


def test_update_device_recomputes_compliance(conn, device_id):
    idmod.update_device(conn, device_id, "LT-ALICE", trust_level="managed",
                        disk_encrypted=True, antivirus=False, os_patched=True)
    device = idmod.get_device(conn, device_id)
    assert device["compliant"] == 0
    assert device["trust_level"] == "managed"


def test_delete_device(conn, device_id):
    idmod.delete_device(conn, device_id)
    assert idmod.get_device(conn, device_id) is None


def test_device_risk_scoring(conn, device_id):
    assert idmod.device_risk(None) == 40
    assert idmod.device_risk(idmod.get_device(conn, device_id)) == 0
    risky = {"trust_level": "untrusted", "disk_encrypted": 0, "antivirus": 0,
             "os_patched": 0, "status": "blocked"}
    assert idmod.device_risk(risky) == 100


def test_resource_crud(conn, resource_id):
    res = idmod.get_resource(conn, resource_id)
    assert res["sensitivity"] == "restricted"
    idmod.update_resource(conn, resource_id, "Finance ERP 2",
                          sensitivity="confidential")
    assert idmod.get_resource(conn, resource_id)["name"] == "Finance ERP 2"
    assert idmod.get_resource_by_name(conn, "Finance ERP 2")["id"] == resource_id
    idmod.delete_resource(conn, resource_id)
    assert idmod.get_resource(conn, resource_id) is None


def test_resource_validation(conn, resource_id):
    with pytest.raises(ValueError):
        idmod.add_resource(conn, "")
    with pytest.raises(ValueError):
        idmod.add_resource(conn, "Finance ERP")  # duplicate
    with pytest.raises(ValueError):
        idmod.add_resource(conn, "X", sensitivity="top-secret")


def test_list_resources_filters(conn, resource_id):
    idmod.add_resource(conn, "Wiki", sensitivity="public")
    assert len(idmod.list_resources(conn, sensitivity="public")) == 1
    assert len(idmod.list_resources(conn, search="Fin")) == 1


def test_dashboard_metrics_demo(demo_conn):
    m = idmod.dashboard_metrics(demo_conn, TODAY)
    assert m["identities"] == 8
    assert m["devices"] == 8
    assert m["resources"] == 6
    assert m["policies"] == 5  # one demo policy is disabled
    assert m["pending_requests"] == 2
    assert m["evaluations"] == 6
    assert m["allowed"] + m["denied"] + m["step_up"] == 6
    assert m["no_mfa"] >= 2


def test_audit_log_written(conn, user_id):
    actions = [a["action"] for a in dbmod.recent_audit(conn)]
    assert "identity_added" in actions


def test_clear_all(conn, user_id, device_id, resource_id):
    dbmod.clear_all(conn)
    assert idmod.list_identities(conn) == []
    assert idmod.list_devices(conn) == []
    assert idmod.list_resources(conn) == []
