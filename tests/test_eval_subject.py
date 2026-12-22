"""REG-02/REG-03: paket özeti kuralı ve eval kanıtının sürüme bağlanması."""

from __future__ import annotations

from docket.manifest import AgentManifest

from agent_registry import store
from agent_registry.eval_subject import same_but_for_version
from agent_registry.gate import load_catalogs, run_gate

from .conftest import EVAL, MANIFEST, SECURITY
from .test_rollback import BASE, _activate, _register

DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64
OTHER_MODEL = {**MANIFEST["model_policy"], "primary": "large-reasoner"}


def _manifest(version: str, **changes) -> dict:
    return {**MANIFEST, "version": version, **changes}


def _create(client, version: str, **changes) -> str:
    r = client.post(f"{BASE}/versions", json={"manifest": _manifest(version, **changes)})
    assert r.status_code == 201, r.text
    return r.json()["manifest_hash"]


def _evidence(manifest_hash: str, **extra) -> dict:
    return {**EVAL, "subject": {"manifest_hash": manifest_hash}, **extra}


def _validate(client, version: str, evidence: dict):
    return client.post(f"{BASE}/versions/{version}:validate", json=evidence)


def _promote(client, version: str):
    return client.post(f"{BASE}/versions/{version}:promote", json={"env": "prod"})


def _policy(client, **rules):
    r = client.put("/v1/policies/subject", json={"rules": rules}, headers=SECURITY)
    assert r.status_code == 200, r.text


def _rollback(client, version: str):
    return client.post(f"{BASE}/versions/{version}:rollback", json={"env": "prod"})


def _audit(client, action: str) -> list[dict]:
    """En yeni olay başta."""
    events = client.get("/v1/audit", params={"limit": 200}, headers=SECURITY).json()["events"]
    return sorted((e for e in events if e["action"] == action), key=lambda e: -e["id"])


def test_prompt_only_change_has_its_own_hash_and_is_a_content_change(client):
    _register(client)
    first = _create(client, "1.0.0", package_digest=DIGEST)
    assert _validate(client, "1.0.0", {**EVAL, "package_digest": DIGEST}).status_code == 200
    assert _promote(client, "1.0.0").status_code == 200
    second = _create(client, "1.1.0", package_digest=OTHER_DIGEST)
    assert _validate(client, "1.1.0", {**EVAL, "package_digest": OTHER_DIGEST}).status_code == 200

    r = _promote(client, "1.1.0")

    assert first != second
    assert r.json()["change_class"] == "content"
    body = client.get(f"{BASE}/resolve").json()
    assert body["manifest"]["package_digest"] == OTHER_DIGEST


def test_hashes_of_manifests_without_the_new_field_are_unchanged():
    manifest = AgentManifest.model_validate(MANIFEST)

    assert "package_digest" not in manifest.canonical_json()
    assert manifest.sha256() == (
        "sha256:00579cd1c8bc28989e9c38b8eac86ec77d0d587d9f2fc65819d1f7b4ec292d65"
    )


def test_require_package_digest_refuses_publication_without_one(client):
    _register(client)
    _create(client, "1.0.0")
    assert _validate(client, "1.0.0", EVAL).status_code == 200
    _policy(client, require_package_digest=True)

    r = _promote(client, "1.0.0")

    assert r.status_code == 409
    assert "package_digest is required" in r.json()["message"]
    _create(client, "1.1.0", package_digest=DIGEST)
    assert _validate(client, "1.1.0", {**EVAL, "package_digest": DIGEST}).status_code == 200
    assert _promote(client, "1.1.0").status_code == 200


def test_evidence_of_another_model_is_refused_without_any_digest(client):
    _register(client)
    first = _create(client, "1.0.0")
    _create(client, "2.0.0", model_policy=OTHER_MODEL)
    _policy(client, require_eval_subject=True)

    stale = _validate(client, "2.0.0", _evidence(first))
    bare = _validate(client, "2.0.0", EVAL)

    assert stale.status_code == bare.status_code == 422
    assert stale.json()["error"] == bare.json()["error"] == "eval_subject_mismatch"


def test_same_digest_but_different_manifest_is_refused(client):
    _register(client)
    first = _create(client, "1.0.0", package_digest=DIGEST)
    second = _create(client, "2.0.0", package_digest=DIGEST, model_policy=OTHER_MODEL)

    r = _validate(client, "2.0.0", _evidence(first, package_digest=DIGEST))

    assert r.status_code == 422  # yanlış subject kural kapalıyken de reddedilir
    assert r.json()["error"] == "eval_subject_mismatch"
    assert _validate(client, "2.0.0", _evidence(second, package_digest=DIGEST)).status_code == 200


def test_digest_may_come_from_the_subject_block(client):
    _register(client)
    manifest_hash = _create(client, "1.0.0", package_digest=DIGEST)
    subject = {"manifest_hash": manifest_hash, "package_digest": DIGEST}

    assert _validate(client, "1.0.0", {**EVAL, "subject": subject}).status_code == 200


def test_the_publish_gate_applies_the_rule_to_already_validated_versions(client):
    _register(client)
    _create(client, "1.0.0")
    assert _validate(client, "1.0.0", EVAL).status_code == 200
    _policy(client, require_eval_subject=True)

    r = _promote(client, "1.0.0")

    assert r.status_code == 409
    assert "eval_subject" in r.json()["message"]


def test_the_gate_compares_subject_with_the_manifest():
    manifest = AgentManifest.model_validate(MANIFEST)
    catalogs = load_catalogs("catalogs")

    def verdict(evidence, **options):
        checks = run_gate(manifest, evidence, catalogs, **options)
        return {c.name: c.passed for c in checks}.get("eval_subject")

    assert verdict(EVAL) is None  # kural kapalı, subject yok: kontrol sayısı değişmez
    assert verdict(EVAL, require_eval_subject=True) is False
    assert verdict(_evidence(manifest.sha256()), require_eval_subject=True) is True
    assert verdict(_evidence(OTHER_DIGEST)) is False


def test_rollback_keeps_working_under_the_rule_and_is_audited(client):
    _register(client)
    _policy(client, require_eval_subject=True)
    hashes = {}
    for version in ("1.0.0", "1.1.0"):
        hashes[version] = _create(client, version)
        assert _validate(client, version, _evidence(hashes[version])).status_code == 200
        assert _promote(client, version).status_code == 200

    r = _rollback(client, "1.0.0")

    assert r.status_code == 200, r.text
    assert r.json()["semver"] == "1.1.1"
    assert client.get(f"{BASE}/resolve").json()["version"] == "1.1.1"
    assert _audit(client, "version.rollback")[0]["detail"]["eval_subject_hash"] == hashes["1.0.0"]

    # rollback'in rollback'i: kanıt hâlâ ilk sürümünki
    assert _rollback(client, "1.1.0").status_code == 200  # 1.1.2
    r = _rollback(client, "1.1.1")
    assert r.status_code == 200, r.text
    assert _audit(client, "version.rollback")[0]["detail"]["eval_subject_hash"] == hashes["1.0.0"]


def test_rollback_to_a_version_published_before_subjects_existed(client):
    _register(client)
    for version in ("1.0.0", "1.1.0"):
        _create(client, version)
        assert _activate(client, version).status_code == 200
    _policy(client, require_eval_subject=True)

    assert _rollback(client, "1.0.0").status_code == 200


def test_rollback_cannot_launder_subjectless_evidence_of_an_unpublished_version(client):
    _register(client)
    _create(client, "1.0.0")
    assert _activate(client, "1.0.0").status_code == 200
    _create(client, "1.1.0")
    assert _validate(client, "1.1.0", EVAL).status_code == 200  # hiç yayınlanmadı
    _policy(client, require_eval_subject=True)

    r = _rollback(client, "1.1.0")

    assert r.status_code == 422
    agent = store.get_agent("denizbank", "claim-triage")
    assert store.get_active_deployment(agent["id"], "prod")["semver"] == "1.0.0"


def test_rollback_does_not_carry_evidence_to_a_manifest_that_differs(client):
    _register(client)
    _policy(client, require_eval_subject=True)
    # Başka bir şema sürümünün yazdığı alan: yeni manifest onu taşımaz.
    stored = {**_manifest("1.0.0"), "extra_authority": "x"}
    agent = store.get_agent("denizbank", "claim-triage")
    old_hash = "sha256:" + "c" * 64
    store.insert_version(
        agent_id=agent["id"],
        semver="1.0.0",
        manifest_json=stored,
        manifest_hash=old_hash,
        git_commit=None,
        eval_suite=EVAL["suite"],
        created_by="ci-bot",
    )
    assert _validate(client, "1.0.0", _evidence(old_hash)).status_code == 200
    assert _promote(client, "1.0.0").status_code == 200
    second = _create(client, "1.1.0")
    assert _validate(client, "1.1.0", _evidence(second)).status_code == 200
    assert _promote(client, "1.1.0").status_code == 200

    r = _rollback(client, "1.0.0")

    assert r.status_code == 422
    assert r.json()["error"] == "eval_subject_mismatch"
    assert client.get(f"{BASE}/resolve").json()["version"] == "1.1.0"


def test_the_carry_over_covers_only_the_carried_evidence(client):
    _register(client)
    for version in ("1.0.0", "1.1.0"):
        _create(client, version)
        assert _activate(client, version).status_code == 200
    assert _rollback(client, "1.0.0").status_code == 200  # 1.1.1, subject'siz kanıtla
    _policy(client, require_eval_subject=True)
    assert client.post(f"{BASE}/versions/1.1.1:block", headers=SECURITY).status_code == 200

    other = _validate(client, "1.1.1", {**EVAL, "success_rate": 0.99})

    assert other.status_code == 422
    assert other.json()["error"] == "eval_subject_mismatch"


def test_only_the_version_number_may_differ_for_a_carry_over():
    base = _manifest("1.0.0", tools=[])

    assert same_but_for_version(base, {k: v for k, v in _manifest("1.0.1").items() if k != "tools"})
    assert not same_but_for_version(base, _manifest("1.0.1", tools=["claim_read"]))
    assert not same_but_for_version(base, _manifest("1.0.1", tools=[], human_gate="never"))
