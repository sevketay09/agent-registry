"""Kayıt, sürüm oluşturma ve doğrulama."""

import json
from typing import Any

from .. import store
from ..artifacts import canonical_bytes
from ..config import get_settings
from ..db import transaction
from ..eval_attestation import EvalAttestationError, verify_attestation
from ..eval_result import EvalEvidenceError, parse_eval_result
from ..eval_subject import carried_subject, subject_problem
from ..manifest import AgentManifest
from ..signers import get_eval_signer
from ..states import TransitionError, check_transition
from .common import (
    RegistryError,
    _artifact_mismatch,
    _artifact_store,
    _baseline_eval,
    _require_version,
)


def register_agent(
    *,
    tenant: str,
    name: str,
    owner_team: str,
    purpose: str,
    actor: str,
    criticality: str = "standard",
    data_classification: str = "internal",
    source_ip: str | None = None,
) -> dict:
    with transaction():
        if store.get_agent(tenant, name):
            raise RegistryError(
                f"{tenant}/{name} is already registered", status=409, code="already_exists"
            )
        agent = store.insert_agent(
            name=name,
            tenant=tenant,
            owner_team=owner_team,
            purpose=purpose,
            criticality=criticality,
            data_classification=data_classification,
        )
        store.insert_audit(
            actor=actor,
            action="agent.register",
            object_type="agent",
            object_id=f"{tenant}/{name}",
            after_hash=None,
            detail={"owner_team": owner_team},
            source_ip=source_ip,
        )
    return agent


def create_version(
    *,
    tenant: str,
    name: str,
    manifest: AgentManifest,
    actor: str,
    git_commit: str | None = None,
    source_ip: str | None = None,
) -> dict:
    with transaction():
        agent = store.get_agent(tenant, name)
        if not agent:
            raise RegistryError(
                f"{tenant}/{name} is not registered", status=404, code="agent_not_found"
            )
        if agent["retired_at"]:
            raise RegistryError(
                "cannot open a new version of a retired agent", status=409, code="agent_retired"
            )
        if manifest.agent != name or manifest.tenant != tenant:
            raise RegistryError(
                "agent/tenant in the manifest do not match the request path",
                status=422,
                code="manifest_mismatch",
            )
        if manifest.owner != agent["owner_team"]:
            raise RegistryError(
                f"manifest owner ({manifest.owner}) does not match the agent owner "
                f"({agent['owner_team']})",
                status=422,
                code="owner_mismatch",
            )
        if store.get_version(agent["id"], manifest.version):
            raise RegistryError(
                f"{name}@{manifest.version} already exists", status=409, code="version_exists"
            )
        manifest_json = json.loads(manifest.canonical_json())
        manifest_hash = manifest.sha256()

        version = store.insert_version(
            agent_id=agent["id"],
            semver=manifest.version,
            manifest_json=manifest_json,
            manifest_hash=manifest_hash,
            git_commit=git_commit,
            eval_suite=manifest.evals.suite,
            created_by=actor,
        )
        deps: list[tuple[str, str]] = []
        deps += [("tool", t) for t in manifest.tools]
        deps += [
            ("model", m)
            for m in filter(
                None, [manifest.model_policy.primary, manifest.model_policy.escalate_to]
            )
        ]
        store.insert_dependencies(version["id"], deps)
        store.insert_audit(
            actor=actor,
            action="version.create",
            object_type="version",
            object_id=f"{tenant}/{name}@{manifest.version}",
            after_hash=manifest_hash,
            detail={"git_commit": git_commit},
            source_ip=source_ip,
        )
    return version


def validate_version(
    *,
    tenant: str,
    name: str,
    semver: str,
    eval_result: dict,
    actor: str,
    source_ip: str | None = None,
) -> dict:
    with transaction():
        version = _require_version(tenant, name, semver)
        manifest = AgentManifest.model_validate(version["manifest_json"])
        _check_eval_gates(manifest, eval_result)
        _check_eval_binding(tenant, version, manifest, eval_result)
        baseline = _baseline_eval(version["agent_id"], exclude_version_id=version["id"])
        if baseline:
            rate = float(eval_result["success_rate"])
            tolerance = get_settings().eval_max_regression
            if rate < baseline["success_rate"] - tolerance:
                raise RegistryError(
                    f"regresyon: {rate:.3f} < {baseline['success_rate']:.3f} - {tolerance:.3f} "
                    f"(active version {baseline['version']})",
                    status=422,
                    code="eval_regression",
                )

        try:
            check_transition(version["state"], "validated")
        except TransitionError as exc:
            raise RegistryError(str(exc), status=409, code="invalid_transition") from exc

        artifact = _artifact_store().put(canonical_bytes(eval_result))
        store.set_eval_result(version["id"], eval_result, eval_result["suite"], artifact)
        store.set_state(version["id"], "validated")
        store.insert_audit(
            actor=actor,
            action="version.validate",
            object_type="version",
            object_id=f"{tenant}/{name}@{semver}",
            after_hash=version["manifest_hash"],
            detail={
                "success_rate": eval_result["success_rate"],
                "artifact": artifact,
                "baseline": baseline,
            },
            source_ip=source_ip,
        )
    return {"semver": semver, "state": "validated", "success_rate": eval_result["success_rate"]}


def _check_eval_gates(manifest: AgentManifest, eval_result: dict) -> None:
    """Kanıt, imza, eşik. Sıra önemli: kanıtsız bir sayının eşiği konuşulmaz."""
    try:
        parse_eval_result(eval_result)
    except EvalEvidenceError as exc:
        raise RegistryError(
            f"eval evidence missing: {exc}", status=422, code="eval_evidence"
        ) from exc

    try:
        verify_attestation(
            eval_result,
            get_eval_signer(get_settings()),
            required=get_settings().eval_require_attestation,
        )
    except EvalAttestationError as exc:
        raise RegistryError(str(exc), status=422, code="eval_attestation") from exc

    suite = eval_result.get("suite")
    if suite != manifest.evals.suite:
        raise RegistryError(
            f"eval suite mismatch: expected {manifest.evals.suite}, got {suite}",
            status=422,
            code="eval_suite_mismatch",
        )
    rate = float(eval_result.get("success_rate", 0.0))
    if rate < manifest.evals.min_success_rate:
        raise RegistryError(
            f"eval threshold not met: {rate:.3f} < {manifest.evals.min_success_rate:.3f}",
            status=422,
            code="eval_threshold",
        )
    suites = eval_result.get("suites") or {}
    for required in manifest.evals.must_pass:
        outcome = suites.get(required)
        if not outcome:
            raise RegistryError(
                f"required suite missing: {required}", status=422, code="eval_missing_suite"
            )
        if not outcome.get("passed"):
            raise RegistryError(
                f"required suite failed: {required}", status=422, code="eval_regression"
            )


def _check_eval_binding(
    tenant: str, version: dict, manifest: AgentManifest, eval_result: dict
) -> None:
    """Kanıt bu pakete ve bu sürüme mi ait?"""
    subject = eval_result.get("subject")
    digest = manifest.effective_package_digest
    if digest:
        claimed = eval_result.get("package_digest")
        if claimed is None and isinstance(subject, dict):
            claimed = subject.get("package_digest")
        if claimed != digest:
            raise RegistryError(
                f"eval evidence package_digest {claimed!r} does not match manifest package_digest",
                status=422,
                code="eval_content_mismatch",
            )
    carried = carried_subject(version, eval_result)
    required = carried is None and any(
        policy["rules"].get("require_eval_subject") for policy in store.list_policies(tenant)
    )
    problem = subject_problem(eval_result, (version["manifest_hash"], carried), required=required)
    if problem:
        raise RegistryError(problem, status=422, code="eval_subject_mismatch")


def eval_evidence(tenant: str, name: str, semver: str) -> dict:
    """Bir sürümün eval özeti + artefakt anahtarı ve doğrulama durumu."""
    version = _require_version(tenant, name, semver)
    result = version.get("eval_result")
    if not result:
        raise RegistryError(
            "no eval result recorded for this version", status=404, code="eval_not_found"
        )
    return {
        "agent": name,
        "tenant": tenant,
        "version": semver,
        "suite": version.get("eval_suite"),
        "eval_result": result,
        "artifact": version.get("eval_artifact"),
        "artifact_verified": version.get("eval_artifact") is not None
        and _artifact_mismatch(version) is None,
    }


def inventory(
    tenant: str | None = None,
    owner: str | None = None,
    stale: bool | None = None,
    limit: int = 100,
    offset: int = 0,
) -> list[dict[str, Any]]:
    return store.list_agents(tenant=tenant, owner=owner, stale=stale, limit=limit, offset=offset)


def inventory_page(
    tenant: str | None = None,
    owner: str | None = None,
    stale: bool | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    return {
        "agents": inventory(tenant=tenant, owner=owner, stale=stale, limit=limit, offset=offset),
        "total": store.count_agents(tenant=tenant, owner=owner, stale=stale),
    }
