import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import db as dbmod  # noqa: E402
import demo_data  # noqa: E402
import identities as idmod  # noqa: E402
import policies as polmod  # noqa: E402

TODAY = "2026-12-17"


@pytest.fixture()
def conn(tmp_path):
    connection = dbmod.get_db(str(tmp_path / "test.db"))
    yield connection
    connection.close()


@pytest.fixture()
def demo_conn(conn):
    demo_data.load_demo(conn, TODAY)
    return conn


@pytest.fixture()
def user_id(conn):
    return idmod.add_identity(conn, "alice", full_name="Alice A",
                              department="IT", role="employee",
                              mfa_enrolled=True, risk_level="low")


@pytest.fixture()
def device_id(conn, user_id):
    return idmod.add_device(conn, "LT-ALICE", identity_id=user_id,
                            trust_level="trusted", disk_encrypted=True,
                            antivirus=True, os_patched=True)


@pytest.fixture()
def resource_id(conn):
    return idmod.add_resource(conn, "Finance ERP", sensitivity="restricted")


@pytest.fixture()
def policy_id(conn, resource_id):
    return polmod.add_policy(conn, "Finance strict", resource_id=resource_id,
                             require_mfa=True, require_compliant_device=True,
                             min_trust="managed",
                             allowed_networks="office,vpn", max_risk=60)


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ZERO_TRUST_DB", str(tmp_path / "web.db"))
    import app as appmod
    monkeypatch.setattr(dbmod, "DEFAULT_DB", str(tmp_path / "web.db"))
    appmod.app.config["TESTING"] = True
    with appmod.app.test_client() as test_client:
        yield test_client
