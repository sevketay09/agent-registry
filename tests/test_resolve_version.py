"""`resolve?version=`: yeni sürüm yayındayken eski sürümle başlayan iş izin yeniler."""

from __future__ import annotations

import pytest

from agent_registry.config import get_settings
from agent_registry.db import pool
from agent_registry.grants import verify_grant
from agent_registry.signers import get_grant_signer

from .conftest import EVAL, SECURITY
from .test_rollback import BASE, _activate, _register, _version

WINDOW_RULE = "max_previous_version_resolve_hours"


def _resolve(client, version, env="prod"):
    return client.get(f"{BASE}/resolve", params={"version": version, "env": env})


def _publish(client, *versions):
    for version in versions:
        _version(client, version)
        assert _activate(client, version).status_code == 200


def _supersede_hours_ago(semver: str, hours: int) -> None:
    """`semver` sürümünün yayınlanma zamanını ve ardıllarınkini geçmişe taşır."""
    with pool().connection() as conn:
        conn.execute(
            """UPDATE deployment d SET deployed_at = d.deployed_at - make_interval(hours => %s)
                 FROM agent_version v
                WHERE v.id = d.version_id AND v.semver >= %s""",
            (hours, semver),
        )
        conn.execute(
            """UPDATE deployment d SET deployed_at = d.deployed_at - interval '1000 hours'
                 FROM agent_version v
                WHERE v.id = d.version_id AND v.semver < %s""",
            (semver,),
        )


@pytest.fixture
def published(client):
    _register(client)
    _publish(client, "1.0.0", "1.1.0")


def test_old_version_gets_its_own_grant_while_a_new_one_is_live(client, published):
    current = _resolve(client, "1.1.0").json()

    r = _resolve(client, "1.0.0")

    assert r.status_code == 200, r.text
    body = r.json()
    assert body["version"] == "1.0.0"
    assert body["manifest"]["version"] == "1.0.0"
    assert set(body) == set(current) == set(client.get(f"{BASE}/resolve").json())
    claims = verify_grant(body["grant"]["token"], get_grant_signer(get_settings()))
    assert claims["version"] == "1.0.0"


def test_without_version_the_live_version_is_served(client, published):
    assert client.get(f"{BASE}/resolve").json()["version"] == "1.1.0"


def test_audit_says_the_version_was_requested(client, published):
    _resolve(client, "1.0.0")
    client.get(f"{BASE}/resolve")

    events = client.get("/v1/audit", headers=SECURITY).json()["events"]
    by_requested = {
        e["detail"].get("requested_version"): e for e in events if e["action"] == "version.resolve"
    }
    assert by_requested["1.0.0"]["object_id"].endswith("@1.0.0")
    assert None in by_requested


@pytest.mark.parametrize(
    ("state", "action", "semver", "headers"),
    [("blocked", "block", "1.1.0", SECURITY), ("retired", "retire", "1.0.0", None)],
)
def test_blocked_or_retired_version_gets_no_grant(
    client, published, state, action, semver, headers
):
    r = client.post(f"{BASE}/versions/{semver}:{action}", headers=headers)
    assert r.status_code == 200, r.text

    r = _resolve(client, semver)

    assert r.status_code == 403, r.text
    assert r.json()["error"] == f"version_{state}"
    assert "grant" not in r.json()


def test_a_version_never_published_in_the_environment_is_refused(client, published):
    _version(client, "1.2.0")
    client.post(f"{BASE}/versions/1.2.0:validate", json=EVAL)

    for version, env in (("1.2.0", "prod"), ("1.0.0", "staging"), ("9.9.9", "prod")):
        r = _resolve(client, version, env)
        assert r.status_code == 404, (version, env, r.text)
        assert r.json()["error"] == "version_not_deployed"


def test_frozen_agent_is_still_423(client, published):
    client.post(f"{BASE}:freeze", json={"reason": "drill"}, headers=SECURITY)

    assert _resolve(client, "1.0.0").status_code == 423


def test_the_window_closes_after_the_successor_is_published(client, published):
    _supersede_hours_ago("1.1.0", 25)  # varsayılan pencere 24 saat

    r = _resolve(client, "1.0.0")

    assert r.status_code == 403
    assert r.json()["error"] == "version_window_expired"
    assert _resolve(client, "1.1.0").status_code == 200


def test_the_window_is_a_policy_setting_and_the_strictest_wins(client, published):
    _supersede_hours_ago("1.1.0", 25)
    client.put("/v1/policies/wide", json={"rules": {WINDOW_RULE: 48}}, headers=SECURITY)
    assert _resolve(client, "1.0.0").status_code == 200

    client.put("/v1/policies/strict", json={"rules": {WINDOW_RULE: 1}}, headers=SECURITY)
    assert _resolve(client, "1.0.0").status_code == 403


def test_the_window_starts_at_the_first_successor_not_the_latest(client, published):
    _supersede_hours_ago("1.1.0", 25)
    _publish(client, "1.2.0")

    assert _resolve(client, "1.0.0").status_code == 403
    assert _resolve(client, "1.1.0").status_code == 200


def test_a_canary_does_not_start_the_window_of_the_live_version(client, published):
    _version(client, "1.2.0")
    client.post(f"{BASE}/versions/1.2.0:validate", json=EVAL)
    r = client.post(f"{BASE}/versions/1.2.0:promote", json={"env": "prod", "canary_weight": 10})
    assert r.status_code == 200, r.text
    _supersede_hours_ago("1.2.0", 100)

    assert _resolve(client, "1.1.0").status_code == 200
    body = _resolve(client, "1.2.0").json()
    assert body["version"] == "1.2.0" and body["canary"] is True


def test_the_window_rule_is_validated(client):
    for bad in (-1, "24", True):
        r = client.put("/v1/policies/p", json={"rules": {WINDOW_RULE: bad}}, headers=SECURITY)
        assert r.status_code == 422, (bad, r.text)


def test_a_version_withdrawn_without_a_successor_is_refused(client, published):
    assert client.post(f"{BASE}/versions/1.1.0:deprecate").status_code == 200

    r = _resolve(client, "1.1.0")

    assert r.status_code == 403
    assert r.json()["error"] == "version_withdrawn"
    assert _resolve(client, "1.0.0").status_code == 200  # ardılı olan sürüm penceresinde


def test_a_drained_region_grants_nothing(client, published):
    r = client.post(f"{BASE}/deployments/prod/default:drain")
    assert r.status_code == 200, r.text

    r = _resolve(client, "1.1.0")

    assert r.status_code == 404
    assert r.json()["error"] == "version_not_deployed"


def test_tenant_freeze_refuses_inside_the_window(client, published):
    r = client.post("/v1/tenants/denizbank:freeze", json={"reason": "drill"}, headers=SECURITY)
    assert r.status_code == 200, r.text

    assert _resolve(client, "1.0.0").status_code == 423
