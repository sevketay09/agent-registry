"""Politika ihracı: nitelikli Rego paketi, geri alınabilir yazma ayarı ve toplu ihraç."""

import json
import subprocess

from .conftest import EVAL, MANIFEST, SECURITY
from .test_policy_semantics import BASE, OPA, _in_force, _subject, requires_opa

# Yeni alanlar eklenmeden önce üretilmiş değerler: alanlar yokken metin bayt bayt aynı kalmalı.
PINNED = {
    "cedar": "sha256:328fe8ea5acccbd50cc701b21a3cc38b073c858258fc071d7d5331327673651d",
    "rego": "sha256:3a02c55012e90748adc4ae3890cf4da9a412fe4608f73452df406bcf457f4008",
}
PINNED_WRITE = {
    "cedar": "sha256:fd5b1fe3ed59d10e74397df5c9993201464ea0ef200725695e1525d63ac1305a",
    "rego": "sha256:f13c1f59d28fc5fdc1867074e9ce1bf11f6aeaacf6d830e457f4822a7f4a9090",
}
RULE = "reversible_write_without_approval_envs"


def _export(client, fmt="rego", version="2.3.1", **params):
    response = client.get(f"{BASE}/versions/{version}/policy", params={"format": fmt, **params})
    assert response.status_code == 200, response.text
    return response.json()


def _tool(client, **fields):
    response = client.put("/v1/catalogs/tools/claim_read", json={"owner": "x", **fields})
    assert response.status_code == 200, response.text


def _policy(client, envs, name="reversible"):
    response = client.put(
        f"/v1/policies/{name}",
        json={"rules": {RULE: envs}},
        headers=SECURITY,
        params={"tenant": "denizbank"},
    )
    assert response.status_code == 200, response.text


def _tainted(client) -> str:
    """Kural 3'ün onay istediği araçlar (Rego'daki küme)."""
    helper = _export(client)["policy"].split("tainted_without_approval if {")
    return helper[1].split("}\n")[0] if len(helper) > 1 else ""


def _canary(client, version="2.4.0"):
    assert (
        client.post(f"{BASE}/versions", json={"manifest": dict(MANIFEST, version=version)})
    ).status_code == 201
    assert client.post(f"{BASE}/versions/{version}:validate", json=EVAL).status_code == 200
    promoted = client.post(
        f"{BASE}/versions/{version}:promote", json={"env": "prod", "canary_weight": 10}
    )
    assert promoted.status_code == 200, promoted.text


def test_hashes_do_not_move_while_the_new_fields_are_absent(client):
    _in_force(client)
    for fmt, expected in PINNED.items():
        assert _export(client, fmt)["policy_hash"] == expected

    _tool(client, kind="write")
    for fmt, expected in PINNED_WRITE.items():
        assert _export(client, fmt)["policy_hash"] == expected

    # Geri alınabilirlik yazılı ama ayar kapalı ya da başka ortam için: onay yine gerekli.
    _tool(client, reversible=True, untrusted_output=True)
    _policy(client, ["staging"])
    for fmt, expected in PINNED_WRITE.items():
        assert _export(client, fmt)["policy_hash"] == expected


def test_the_catalogue_keeps_the_new_fields(client):
    _tool(client, kind="write", reversible=False, untrusted_output=True)
    _tool(client)  # gönderilmeyen alan silinmez

    tools = client.get("/v1/catalogs/tools").json()["tools"]
    entry = next(t for t in tools if t["name"] == "claim_read")
    assert (entry["reversible"], entry["untrusted_output"]) == (False, True)


def test_the_setting_skips_rule_three_only_for_a_reversible_write(client):
    _in_force(client)
    _policy(client, ["prod"])
    for fields in ({"kind": "write"}, {"kind": "write", "reversible": False}):
        _tool(client, **fields)
        assert _export(client)["policy_hash"] == PINNED_WRITE["rego"], fields

    _tool(client, kind="egress", reversible=True)
    assert '"claim_read"' in _tainted(client)

    _tool(client, kind="write", reversible=True)
    text = _export(client)["policy"]
    assert '"claim_read"' not in _tainted(client)
    assert '"branch_assign"' in _tainted(client)  # geri alınabilir denmeyen yazma onay ister
    assert "rule 3: reversible writes need no approval in prod: ['claim_read']" in text


def test_every_policy_that_sets_the_rule_must_allow_the_environment(client):
    _in_force(client)
    _tool(client, kind="write", reversible=True)
    _policy(client, ["prod"])
    _policy(client, [], name="stricter")

    assert '"claim_read"' in _tainted(client)


def test_a_misspelt_environment_list_is_refused(client):
    response = client.put("/v1/policies/x", json={"rules": {RULE: "prod"}}, headers=SECURITY)
    assert response.status_code == 422


def test_the_qualified_package_names_tenant_and_version(client):
    _in_force(client)
    plain = _export(client)
    qualified = _export(client, package="qualified")

    head = 'package docket.by_version["denizbank"]["claim-triage"]["2.3.1"]'
    assert qualified["policy"].startswith(head + "\n")
    assert qualified["package"] == head.removeprefix("package ")
    assert "package" not in plain
    assert plain["policy_hash"] == PINNED["rego"]
    assert (
        client.get(f"{BASE}/versions/2.3.1/policy?format=cedar&package=qualified").status_code
        == 422
    )


@requires_opa
def test_two_versions_live_in_one_opa(client, tmp_path):
    _in_force(client)
    _canary(client)
    paths = []
    for version in ("2.3.1", "2.4.0"):
        path = tmp_path / f"{version}.rego"
        path.write_text(_export(client, version=version, package="qualified")["policy"])
        paths += ["-d", str(path)]

    def allow(package_version: str, subject_version: str) -> bool:
        payload = tmp_path / "input.json"
        payload.write_text(
            json.dumps(
                {
                    "subject": _subject(version=subject_version),
                    "action": {"operation": "invoke_tool", "tool": "claim_read"},
                    "context": {"env": "prod"},
                }
            )
        )
        query = f'data.docket.by_version["denizbank"]["claim-triage"]["{package_version}"].allow'
        result = subprocess.run(
            [OPA, "eval", "-f", "json", *paths, "-i", str(payload), query],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        return json.loads(result.stdout)["result"][0]["expressions"][0]["value"]

    assert allow("2.3.1", "2.3.1") is True
    assert allow("2.4.0", "2.4.0") is True
    assert allow("2.3.1", "2.4.0") is False


def test_the_bundle_holds_every_rule_in_force_in_one_environment(client):
    _in_force(client)
    _canary(client)

    body = client.get("/v1/policy-bundle", params={"env": "prod", "format": "rego"}).json()

    assert [(p["agent"], p["version"]) for p in body["policies"]] == [
        ("claim-triage", "2.3.1"),
        ("claim-triage", "2.4.0"),
    ]
    assert body["count"] == 2
    assert all(p["policy"].startswith("package docket.by_version[") for p in body["policies"])
    assert body["policies"][0] == _export(client, package="qualified")
    assert body["bundle_hash"].startswith("sha256:")
    empty = client.get("/v1/policy-bundle", params={"env": "staging"}).json()
    assert (empty["count"], empty["policies"]) == (0, [])


def test_the_bundle_is_scoped_to_the_keys_tenant(client, anon_client):
    assert anon_client.get("/v1/policy-bundle").status_code == 401
    assert client.get("/v1/policy-bundle", params={"tenant": "other"}).status_code == 403
