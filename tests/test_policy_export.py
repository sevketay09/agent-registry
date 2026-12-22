"""Politika ihracı: manifestin verdiği yetki Cedar/Rego olarak, deterministik.

Bu testler üç şeyi çiviliyor: (1) metin manifestten türüyor ve iki dilde aynı kararı anlatıyor,
(2) sürüm yürürlükte değilken politika **hiçbir şeye** izin vermiyor, (3) `policy_hash` aynı
girdi için her koşuda aynı — CI'da çivilenebilir.
"""

from __future__ import annotations

from .conftest import EVAL, MANIFEST

BASE = "/v1/agents/denizbank/claim-triage"


def _deployed(client, version="2.3.1"):
    assert (
        client.post(
            "/v1/agents",
            json={
                "name": "claim-triage",
                "tenant": "denizbank",
                "owner_team": "hasar-operasyon",
                "purpose": "Hasar ihbarını branşa ve uzmanlığa yönlendirir",
            },
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"{BASE}/versions", json={"manifest": dict(MANIFEST, version=version)}
        ).status_code
        == 201
    )
    assert client.post(f"{BASE}/versions/{version}:validate", json=EVAL).status_code == 200
    promoted = client.post(f"{BASE}/versions/{version}:promote", json={"env": "prod"})
    assert promoted.status_code == 200, promoted.text
    return version


def test_cedar_names_the_tools_the_tenant_and_every_scope(client):
    _deployed(client)

    body = client.get(f"{BASE}/versions/2.3.1/policy?format=cedar").json()

    policy = body["policy"]
    assert body["in_force"] is True
    assert body["format"] == "cedar"
    for tool in MANIFEST["tools"]:
        assert f'Docket::Action::"{tool}"' in policy
    for scope in MANIFEST["data_scopes"]:
        assert f'context.scopes.contains("{scope}")' in policy
    assert 'resource == Docket::Tenant::"denizbank"' in policy
    assert policy.count("permit (") == 1
    assert policy.count(")") == policy.count("(")


def test_rego_denies_by_default_and_requires_every_scope(client):
    _deployed(client)

    body = client.get(f"{BASE}/versions/2.3.1/policy?format=rego").json()

    policy = body["policy"]
    assert "package docket.claim_triage" in policy
    assert "default allow := false" in policy
    assert 'input.action.operation == "invoke_tool"' in policy
    for tool in MANIFEST["tools"]:
        assert f'"{tool}"' in policy
    for scope in MANIFEST["data_scopes"]:
        assert f'"{scope}"' in policy
    assert "every scope in" in policy
    assert policy.count("{") == policy.count("}")


def test_the_hash_is_deterministic_and_pins_the_text(client):
    _deployed(client)

    first = client.get(f"{BASE}/versions/2.3.1/policy?format=cedar").json()
    second = client.get(f"{BASE}/versions/2.3.1/policy?format=cedar").json()

    assert first["policy"] == second["policy"]
    assert first["policy_hash"] == second["policy_hash"]
    assert first["policy_hash"].startswith("sha256:")
    assert len(first["policy_hash"]) == len("sha256:") + 64


def test_a_version_that_is_not_in_force_exports_a_deny_everything_policy(client):
    """Onaylanmamış sürümün politikası 'izin' üretmemeli: eski metin yeni yetki dağıtmasın."""
    assert (
        client.post(
            "/v1/agents",
            json={
                "name": "claim-triage",
                "tenant": "denizbank",
                "owner_team": "hasar-operasyon",
                "purpose": "Hasar ihbarını branşa ve uzmanlığa yönlendirir",
            },
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"{BASE}/versions", json={"manifest": dict(MANIFEST, version="4.0.0")}
        ).status_code
        == 201
    )

    cedar = client.get(f"{BASE}/versions/4.0.0/policy?format=cedar").json()
    rego = client.get(f"{BASE}/versions/4.0.0/policy?format=rego").json()

    assert cedar["in_force"] is False
    assert "forbid (principal, action, resource)" in cedar["policy"]
    assert "permit (" not in cedar["policy"]
    assert "default allow := false" in rego["policy"]
    assert "invoke_tool" not in rego["policy"]


def test_an_active_version_without_a_deployment_is_still_denied(client):
    _deployed(client)

    staged = client.get(f"{BASE}/versions/2.3.1/policy?format=cedar&env=staging").json()

    assert staged["in_force"] is False
    assert "no active deployment in staging" in staged["policy"]


def test_an_unknown_format_is_refused(client):
    _deployed(client)

    response = client.get(f"{BASE}/versions/2.3.1/policy?format=yaml")

    assert response.status_code == 422
    assert response.json()["error"] == "unknown_policy_format"


def test_an_unknown_version_is_a_404(client):
    _deployed(client)

    response = client.get(f"{BASE}/versions/9.9.9/policy?format=cedar")

    assert response.status_code == 404
    assert response.json()["error"] == "unknown_version"


def test_the_export_is_audited(client, security_client):
    _deployed(client)

    client.get(f"{BASE}/versions/2.3.1/policy?format=cedar")

    actions = [e["action"] for e in security_client.get("/v1/audit").json()["events"]]
    assert "policy.export" in actions


def test_the_policy_endpoint_needs_a_key(client, anon_client):
    _deployed(client)

    assert anon_client.get(f"{BASE}/versions/2.3.1/policy?format=cedar").status_code == 401


def test_another_tenants_agent_is_not_readable_through_the_path(client):
    _deployed(client)

    response = client.get("/v1/agents/baska-banka/claim-triage/versions/2.3.1/policy")

    assert response.status_code == 403
    assert response.json()["error"] == "forbidden_tenant"


def test_a_candidate_is_in_force_only_where_it_is_deployed_itself(client):
    """staging yayını sürümü `candidate` bırakır, ama araçları kapanmamalı."""
    _deployed(client)
    for version in ("2.4.0", "2.5.0"):
        manifest = dict(MANIFEST, version=version)
        assert client.post(f"{BASE}/versions", json={"manifest": manifest}).status_code == 201
        assert client.post(f"{BASE}/versions/{version}:validate", json=EVAL).status_code == 200
    staged = client.post(f"{BASE}/versions/2.4.0:promote", json={"env": "staging"})
    assert staged.status_code == 200, staged.text

    def in_force(version, env):
        return client.get(f"{BASE}/versions/{version}/policy?format=rego&env={env}").json()[
            "in_force"
        ]

    assert in_force("2.4.0", "staging") is True
    assert in_force("2.4.0", "prod") is False
    assert in_force("2.5.0", "staging") is False  # bir kardeşi yayında, kendisi değil
