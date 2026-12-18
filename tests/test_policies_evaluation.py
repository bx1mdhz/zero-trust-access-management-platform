import pytest

import identities as idmod
import policies as polmod


def test_parse_networks():
    assert polmod.parse_networks("office, vpn") == ["office", "vpn"]
    assert polmod.parse_networks(["home"]) == ["home"]
    with pytest.raises(ValueError):
        polmod.parse_networks("moon")
    with pytest.raises(ValueError):
        polmod.parse_networks("")


def test_add_policy_validation(conn, resource_id):
    with pytest.raises(ValueError):
        polmod.add_policy(conn, "")
    with pytest.raises(ValueError):
        polmod.add_policy(conn, "P", min_trust="ultra")
    with pytest.raises(ValueError):
        polmod.add_policy(conn, "P", max_risk=101)
    with pytest.raises(ValueError):
        polmod.add_policy(conn, "P", max_risk="high")
    with pytest.raises(ValueError):
        polmod.add_policy(conn, "P", resource_id=999)
    with pytest.raises(ValueError):
        polmod.add_policy(conn, "P", allowed_networks="satellite")


def test_policy_duplicate_name(conn, policy_id):
    with pytest.raises(ValueError):
        polmod.add_policy(conn, "Finance strict")


def test_policy_crud(conn, policy_id):
    policy = polmod.get_policy(conn, policy_id)
    assert policy["resource_name"] == "Finance ERP"
    polmod.update_policy(conn, policy_id, "Finance stricter", max_risk=40,
                         allowed_networks=["office"], require_mfa=True,
                         enabled=False)
    updated = polmod.get_policy(conn, policy_id)
    assert updated["name"] == "Finance stricter"
    assert updated["enabled"] == 0
    assert updated["allowed_networks"] == "office"
    polmod.delete_policy(conn, policy_id)
    assert polmod.get_policy(conn, policy_id) is None


def test_list_policies_filters(conn, policy_id):
    polmod.add_policy(conn, "Global", enabled=False)
    assert len(polmod.list_policies(conn)) == 2
    assert len(polmod.list_policies(conn, enabled=True)) == 1
    assert len(polmod.list_policies(conn, search="Fin")) == 1


def test_allow_happy_path(conn, user_id, device_id, resource_id, policy_id):
    result = polmod.evaluate(conn, user_id, resource_id, device_id=device_id,
                             network="office", mfa_verified=True)
    assert result["decision"] == "allow"
    assert result["risk_score"] <= 60
    assert result["policies"] == ["Finance strict"]


def test_step_up_when_mfa_missing(conn, user_id, device_id, resource_id,
                                  policy_id):
    result = polmod.evaluate(conn, user_id, resource_id, device_id=device_id,
                             network="office", mfa_verified=False)
    assert result["decision"] == "step_up_mfa"
    assert any("MFA" in r for r in result["reasons"])


def test_deny_when_mfa_not_enrolled(conn, device_id, resource_id, policy_id):
    other = idmod.add_identity(conn, "nomfa", mfa_enrolled=False)
    dev = idmod.add_device(conn, "LT-NOMFA", identity_id=other,
                           trust_level="trusted", disk_encrypted=True,
                           antivirus=True, os_patched=True)
    result = polmod.evaluate(conn, other, resource_id, device_id=dev,
                             network="office", mfa_verified=False)
    assert result["decision"] == "deny"
    assert any("not enrolled" in r for r in result["reasons"])


def test_deny_public_network(conn, user_id, device_id, resource_id, policy_id):
    result = polmod.evaluate(conn, user_id, resource_id, device_id=device_id,
                             network="public", mfa_verified=True)
    assert result["decision"] == "deny"
    assert any("network" in r for r in result["reasons"])


def test_deny_noncompliant_device(conn, user_id, resource_id, policy_id):
    dev = idmod.add_device(conn, "LT-BAD", identity_id=user_id,
                           trust_level="trusted", disk_encrypted=False,
                           antivirus=True, os_patched=True)
    result = polmod.evaluate(conn, user_id, resource_id, device_id=dev,
                             network="office", mfa_verified=True)
    assert result["decision"] == "deny"
    assert any("not compliant" in r for r in result["reasons"])


def test_deny_low_trust_device(conn, user_id, resource_id, policy_id):
    dev = idmod.add_device(conn, "LT-BYOD", identity_id=user_id,
                           trust_level="untrusted", disk_encrypted=True,
                           antivirus=True, os_patched=True)
    result = polmod.evaluate(conn, user_id, resource_id, device_id=dev,
                             network="office", mfa_verified=True)
    assert result["decision"] == "deny"
    assert any("trust" in r for r in result["reasons"])


def test_deny_no_device_when_required(conn, user_id, resource_id, policy_id):
    result = polmod.evaluate(conn, user_id, resource_id, network="office",
                             mfa_verified=True)
    assert result["decision"] == "deny"


def test_deny_disabled_identity(conn, device_id, resource_id, policy_id):
    disabled = idmod.add_identity(conn, "gone", status="disabled",
                                  mfa_enrolled=True)
    result = polmod.evaluate(conn, disabled, resource_id, network="office",
                             mfa_verified=True)
    assert result["decision"] == "deny"
    assert any("disabled" in r for r in result["reasons"])


def test_deny_blocked_device(conn, user_id, resource_id, policy_id):
    dev = idmod.add_device(conn, "LT-LOST", identity_id=user_id,
                           trust_level="trusted", disk_encrypted=True,
                           antivirus=True, os_patched=True, status="blocked")
    result = polmod.evaluate(conn, user_id, resource_id, device_id=dev,
                             network="office", mfa_verified=True)
    assert result["decision"] == "deny"
    assert any("blocked" in r for r in result["reasons"])


def test_deny_other_persons_device(conn, device_id, resource_id, policy_id):
    other = idmod.add_identity(conn, "mallory", mfa_enrolled=True)
    result = polmod.evaluate(conn, other, resource_id, device_id=device_id,
                             network="office", mfa_verified=True)
    assert result["decision"] == "deny"
    assert any("another identity" in r for r in result["reasons"])


def test_deny_risk_over_max(conn, resource_id, policy_id):
    risky = idmod.add_identity(conn, "risky", role="contractor",
                               mfa_enrolled=True, risk_level="critical")
    dev = idmod.add_device(conn, "LT-RISKY", identity_id=risky,
                           trust_level="managed", disk_encrypted=True,
                           antivirus=True, os_patched=True)
    result = polmod.evaluate(conn, risky, resource_id, device_id=dev,
                             network="vpn", mfa_verified=True)
    assert result["decision"] == "deny"
    assert any("risk" in r for r in result["reasons"])


def test_group_policy_only_applies_to_group(conn, user_id, device_id,
                                            resource_id):
    polmod.add_policy(conn, "Contractors only", target_group="contractor",
                      require_mfa=True, allowed_networks="vpn")
    identity = idmod.get_identity(conn, user_id)
    resource = idmod.get_resource(conn, resource_id)
    assert polmod.applicable_policies(conn, identity, resource) == []


def test_disabled_policy_never_applies(conn, user_id, device_id, resource_id):
    polmod.add_policy(conn, "Off", require_mfa=True, enabled=False,
                      allowed_networks="office")
    result = polmod.evaluate(conn, user_id, resource_id, device_id=device_id,
                             network="home", mfa_verified=True)
    assert result["decision"] == "allow"
    assert result["policies"] == []


def test_default_policy_sensitive_needs_mfa(conn, user_id, device_id,
                                            resource_id):
    result = polmod.evaluate(conn, user_id, resource_id, device_id=device_id,
                             network="office", mfa_verified=False)
    assert result["decision"] == "step_up_mfa"


def test_evaluate_unknown_ids(conn, user_id, resource_id):
    with pytest.raises(ValueError):
        polmod.evaluate(conn, 999, resource_id)
    with pytest.raises(ValueError):
        polmod.evaluate(conn, user_id, 999)
    with pytest.raises(ValueError):
        polmod.evaluate(conn, user_id, resource_id, device_id=999)
    with pytest.raises(ValueError):
        polmod.evaluate(conn, user_id, resource_id, network="moon")


def test_evaluation_recorded_and_session_created(
        conn, user_id, device_id, resource_id, policy_id):
    result = polmod.evaluate(conn, user_id, resource_id, device_id=device_id,
                             network="office", mfa_verified=True,
                             create_session=True)
    assert result["evaluation_id"]
    assert result["session_id"]
    rows = polmod.list_evaluations(conn, decision="allow")
    assert len(rows) == 1
    assert rows[0]["username"] == "alice"


def test_no_session_on_deny(conn, user_id, device_id, resource_id, policy_id):
    result = polmod.evaluate(conn, user_id, resource_id, device_id=device_id,
                             network="public", mfa_verified=True,
                             create_session=True)
    assert result["decision"] == "deny"
    assert "session_id" not in result


def test_compute_risk_bounds(conn, user_id, device_id, resource_id):
    identity = idmod.get_identity(conn, user_id)
    device = idmod.get_device(conn, device_id)
    resource = idmod.get_resource(conn, resource_id)
    office = polmod.compute_risk(identity, device, resource, "office", True)
    public = polmod.compute_risk(identity, None, resource, "public", False)
    assert 0 <= office < public <= 100


def test_demo_evaluations_cover_decisions(demo_conn):
    decisions = {e["decision"] for e in polmod.list_evaluations(demo_conn)}
    assert decisions == {"allow", "deny", "step_up_mfa"}


@pytest.mark.parametrize("network", ["office", "vpn"])
def test_allowed_networks_pass(conn, user_id, device_id, resource_id,
                               policy_id, network):
    result = polmod.evaluate(conn, user_id, resource_id, device_id=device_id,
                             network=network, mfa_verified=True)
    assert result["decision"] == "allow"


@pytest.mark.parametrize("network", ["home", "public"])
def test_disallowed_networks_deny(conn, user_id, device_id, resource_id,
                                  policy_id, network):
    result = polmod.evaluate(conn, user_id, resource_id, device_id=device_id,
                             network=network, mfa_verified=True)
    assert result["decision"] == "deny"


def test_suspended_identity_denied(conn, resource_id):
    suspended = idmod.add_identity(conn, "susp", status="suspended",
                                   mfa_enrolled=True)
    result = polmod.evaluate(conn, suspended, resource_id, mfa_verified=True)
    assert result["decision"] == "deny"


def test_disabled_resource_denied(conn, user_id):
    res = idmod.add_resource(conn, "Old App", status="disabled")
    result = polmod.evaluate(conn, user_id, res, mfa_verified=True)
    assert result["decision"] == "deny"
    assert any("resource is disabled" in r for r in result["reasons"])


def test_global_and_specific_policies_both_apply(demo_conn):
    sara = idmod.get_identity_by_username(demo_conn, "sara.admin")
    erp = idmod.get_resource_by_name(demo_conn, "DEMO Finance ERP")
    names = [p["name"] for p in
             polmod.applicable_policies(demo_conn, sara, erp)]
    assert "DEMO Finance ERP strict" in names
    assert "DEMO Baseline MFA" in names
    assert names[0] == "DEMO Finance ERP strict"  # specific first
