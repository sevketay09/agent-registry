"""Terfi ve yaşam döngüsü geçişleri."""

import json
from datetime import UTC, datetime, timedelta

from .. import store
from ..config import get_settings
from ..db import transaction
from ..eval_attestation import attestation_hash
from ..eval_subject import rollback_subject
from ..gate import gate_passed
from ..manifest import AgentManifest
from ..policy import (
    content_change_needs_approval,
    manifest_changes,
    required_approvals,
    required_roles_for_change,
)
from ..states import TransitionError, check_transition
from .catalogs import _evaluate_gate, _gate_payload, current_policy_hash
from .common import RegistryError, _require_version, next_patch
from .registry import create_version, validate_version


def promote_version(
    *,
    tenant: str,
    name: str,
    semver: str,
    actor: str,
    env: str = "prod",
    region: str = "default",
    canary_weight: int = 0,
    source_ip: str | None = None,
    force: bool = False,
) -> dict:
    if not 0 <= canary_weight <= 100:
        raise RegistryError(
            "canary weight must be between 0 and 100", status=422, code="invalid_weight"
        )
    rejection: list | None = None
    pending: dict | None = None
    settings = get_settings()
    required = settings.promotion_required_approvals
    with transaction():
        version = _require_version(tenant, name, semver)
        agent = store.get_agent(tenant, name)
        if agent and agent["retired_at"]:
            raise RegistryError(
                "a retired agent cannot be promoted", status=409, code="agent_retired"
            )
        if version["state"] not in ("validated", "candidate", "active"):
            raise RegistryError(
                f"promotion requires validated/candidate/active (current: {version['state']})",
                status=409,
                code="not_validated",
            )

        manifest = AgentManifest.model_validate(version["manifest_json"])
        checks = _evaluate_gate(tenant, manifest, version)
        # Hangi politika kümesi bu kararı verdi: politika sonradan değişse de kayıt okunur kalır.
        policy_hash = current_policy_hash(tenant)
        previous_env = store.get_active_deployment(version["agent_id"], env, region)
        previous_active = store.get_active_version(version["agent_id"]) if env == "prod" else None
        from_version = previous_env["id"] if previous_env else None
        if from_version is None and previous_active and previous_active["id"] != version["id"]:
            from_version = previous_active["id"]
        # Değişiklik sınıfı: yalnız amaç/eval/SLA değiştiyse içerik; araç, kapsam, model, sahip,
        # insan kapısı, çağıranlar, pilot grubu, bulut izni değiştiyse yetki değişikliği.
        previous_manifest = None
        if previous_env is not None:
            previous_manifest = previous_env.get("manifest_json")
        elif previous_active is not None:
            previous_manifest = previous_active.get("manifest_json")
        changes = manifest_changes(previous_manifest, manifest)
        change_class = (
            "initial" if previous_manifest is None else ("authority" if changes else "content")
        )
        policies = store.list_policies(tenant)
        required = required_approvals(policies, agent, required)
        skip_approvals = change_class == "content" and not content_change_needs_approval(policies)
        required_roles: list[str] = (
            [] if skip_approvals else required_roles_for_change(policies, changes)
        )
        if skip_approvals:
            required = 0
        before_hash = (
            previous_env["manifest_hash"]
            if previous_env
            else (previous_active["manifest_hash"] if previous_active else None)
        )

        if not gate_passed(checks):
            # kapı geçmedi: reddi kaydet, sürüm durumunu değiştirme
            store.insert_promotion(
                from_version=from_version,
                to_version=version["id"],
                gate_results=_gate_payload(checks),
                approver=actor,
                decision="rejected",
                env=env,
                region=region,
                requested_by=actor,
                policy_hash=policy_hash,
            )
            store.insert_audit(
                actor=actor,
                action="version.promote_rejected",
                object_type="version",
                object_id=f"{tenant}/{name}@{semver}",
                before_hash=before_hash,
                after_hash=version["manifest_hash"],
                detail={"env": env, "failed": [c.name for c in checks if not c.passed]},
                source_ip=source_ip,
            )
            rejection = checks
        elif (required > 1 or required_roles) and not force and canary_weight == 0:
            # Dört göz: kapı geçse de terfi, ek onaylar gelene kadar pending kalır.
            record = store.insert_promotion(
                from_version=from_version,
                to_version=version["id"],
                gate_results=_gate_payload(checks),
                approver=actor,
                decision="pending",
                env=env,
                region=region,
                requested_by=actor,
                policy_hash=policy_hash,
                expires_at=datetime.now(UTC)
                + timedelta(hours=settings.promotion_approval_ttl_hours),
            )
            store.insert_approval(record["id"], actor)
            store.insert_audit(
                actor=actor,
                action="version.promote_requested",
                object_type="version",
                object_id=f"{tenant}/{name}@{semver}",
                before_hash=before_hash,
                after_hash=version["manifest_hash"],
                detail={"env": env, "promotion_id": record["id"], "required": required},
                source_ip=source_ip,
            )
            pending = {
                "promotion_id": record["id"],
                "required": required,
                "required_roles": required_roles,
            }
        elif canary_weight > 0:
            # Canary: aktif sürüm ve durumu değişmez; sadece ağırlıklı bir deployment eklenir.
            store.stop_canary_deployments(version["agent_id"], env, region)
            deployment = store.insert_deployment(
                version_id=version["id"],
                agent_id=version["agent_id"],
                env=env,
                region=region,
                deployed_by=actor,
                config_hash=version["manifest_hash"],
                status="canary",
                canary_weight=canary_weight,
            )
            record = store.insert_promotion(
                from_version=from_version,
                to_version=version["id"],
                gate_results=_gate_payload(checks),
                approver=actor,
                decision="approved",
                env=env,
                region=region,
                requested_by=actor,
                policy_hash=policy_hash,
            )
            store.insert_audit(
                actor=actor,
                action="version.promote_canary",
                object_type="version",
                object_id=f"{tenant}/{name}@{semver}",
                before_hash=before_hash,
                after_hash=version["manifest_hash"],
                detail={"env": env, "region": region, "weight": canary_weight},
                source_ip=source_ip,
            )
        else:
            if env == "prod":
                if version["state"] != "active":
                    check_transition(version["state"], "active")
                    if previous_active and previous_active["id"] != version["id"]:
                        check_transition(previous_active["state"], "deprecated")
                        store.set_state(previous_active["id"], "deprecated")
                        store.stop_deployments(previous_active["id"])
                    store.set_state(version["id"], "active")
            elif version["state"] == "validated":
                # prod dışı terfi: aktif sürüm değişmez, sürüm aday olur
                check_transition(version["state"], "candidate")
                store.set_state(version["id"], "candidate")

            store.stop_env_deployments(version["agent_id"], env, region)
            deployment = store.insert_deployment(
                version_id=version["id"],
                agent_id=version["agent_id"],
                env=env,
                region=region,
                deployed_by=actor,
                config_hash=version["manifest_hash"],
            )
            record = store.insert_promotion(
                from_version=from_version,
                to_version=version["id"],
                gate_results=_gate_payload(checks),
                approver=actor,
                decision="approved",
                env=env,
                region=region,
                requested_by=actor,
                policy_hash=policy_hash,
            )
            store.insert_audit(
                actor=actor,
                action="version.promote",
                object_type="version",
                object_id=f"{tenant}/{name}@{semver}",
                before_hash=before_hash,
                after_hash=version["manifest_hash"],
                detail={
                    "env": env,
                    "region": region,
                    "replaced": previous_env["semver"] if previous_env else None,
                    "change_class": change_class,
                    "approval_skipped": "content_only" if skip_approvals else None,
                    "required_roles": required_roles,
                },
                source_ip=source_ip,
            )

    if rejection is not None:
        failures = "; ".join(f"{c.name}: {c.detail}" for c in rejection if not c.passed)
        raise RegistryError(f"gate failed — {failures}", status=409, code="gate_failed")

    if pending is not None:
        return {
            "semver": semver,
            "state": "pending",
            "env": env,
            "promotion_id": pending["promotion_id"],
            "policy_hash": policy_hash,
            "required": pending["required"],
            "required_roles": pending["required_roles"],
            "change_class": change_class,
            "approvals": 1,
        }

    if canary_weight > 0:
        final_state = "canary"
    else:
        final_state = "active" if env == "prod" or version["state"] == "active" else "candidate"
    return {
        "semver": semver,
        "state": final_state,
        "env": env,
        "region": region,
        "canary_weight": canary_weight,
        "promotion_id": record["id"],
        "policy_hash": record.get("policy_hash"),
        "replaced": previous_env["semver"] if previous_env else None,
        "change_class": change_class,
        "required_roles": required_roles,
        "deployment_id": deployment["id"],
    }


def promotion_context(promotion_id: int) -> dict:
    row = store.get_promotion_context(promotion_id)
    if not row:
        raise RegistryError(
            f"promotion not found: {promotion_id}", status=404, code="promotion_not_found"
        )
    return row


def _pending_required_roles(context: dict, agent: dict | None, policies: list[dict]) -> set[str]:
    """Bekleyen terfi için rol gereksinimi: aday manifest ile o ortamdaki etkin manifestin farkı."""
    if agent is None:
        return set()
    candidate = store.get_version(agent["id"], context["semver"])
    if candidate is None:
        return set()
    manifest = AgentManifest.model_validate(candidate["manifest_json"])
    env = context.get("env") or "prod"
    previous = store.get_active_deployment(agent["id"], env, context.get("region") or "default")
    if previous is None and env == "prod":
        previous = store.get_active_version(agent["id"])
    previous_manifest = previous.get("manifest_json") if previous else None
    changes = manifest_changes(previous_manifest, manifest)
    change_class = (
        "initial" if previous_manifest is None else ("authority" if changes else "content")
    )
    if change_class == "content" and not content_change_needs_approval(policies):
        return set()
    return set(required_roles_for_change(policies, changes))


def approve_promotion(
    *,
    promotion_id: int,
    actor: str,
    roles: list[str] | None = None,
    source_ip: str | None = None,
) -> dict:
    """Pending terfiyi onaylar; yeterli farklı aktör **ve** zorunlu roller gelince yürütür.

    Rol gereksinimi (`required_approver_roles`) değişen alanlara göre hesaplanır; onaylayanın
    taşıdığı roller onay kaydına yazılır. Rolü eksik onay terfiyi yürütmez, `missing_roles` ile
    bekler.
    """
    settings = get_settings()
    with transaction():
        context = promotion_context(promotion_id)
        agent = store.get_agent(context["tenant"], context["name"])
        policies = store.list_policies(context["tenant"])
        required = required_approvals(
            policies,
            agent,
            settings.promotion_required_approvals,
        )
        if context["decision"] != "pending":
            raise RegistryError(
                f"promotion is not pending (current: {context['decision']})",
                status=409,
                code="promotion_not_pending",
            )
        expires_at = context.get("expires_at")
        if expires_at is not None and expires_at <= datetime.now(UTC):
            raise RegistryError(
                "the promotion request has expired", status=409, code="approval_expired"
            )
        if actor == context["requested_by"]:
            raise RegistryError(
                "the requester cannot approve their own promotion",
                status=409,
                code="self_approval",
            )
        if store.insert_approval(promotion_id, actor, roles) is None:
            raise RegistryError(
                "this actor already approved the promotion",
                status=409,
                code="already_approved",
            )
        approvals = store.count_approvals(promotion_id)
        needed_roles = _pending_required_roles(context, agent, policies)
        granted_roles = store.approval_roles(promotion_id)
        missing_roles = sorted(needed_roles - granted_roles)
        if approvals < required or missing_roles:
            return {
                "status": "pending",
                "promotion_id": promotion_id,
                "approvals": approvals,
                "required": required,
                "required_roles": sorted(needed_roles),
                "missing_roles": missing_roles,
            }
        promoted = promote_version(
            tenant=context["tenant"],
            name=context["name"],
            semver=context["semver"],
            actor=actor,
            env=context["env"],
            region=context.get("region") or "default",
            source_ip=source_ip,
            force=True,
        )
        store.set_promotion_decision(promotion_id, "approved")
        store.insert_audit(
            actor=actor,
            action="version.promote_approved",
            object_type="version",
            object_id=f"{context['tenant']}/{context['name']}@{context['semver']}",
            detail={"promotion_id": promotion_id, "approvals": approvals},
            source_ip=source_ip,
        )
    return promoted


def retire_agent(*, tenant: str, name: str, actor: str, source_ip: str | None = None) -> dict:
    """Ajanı emekliye ayırır; deployment'ları kapatır ve audit yazar."""
    with transaction():
        agent = store.get_agent(tenant, name)
        if not agent:
            raise RegistryError(
                f"{tenant}/{name} is not registered", status=404, code="agent_not_found"
            )
        retired = store.retire_agent(tenant, name)
        if retired is None:
            raise RegistryError(
                f"{tenant}/{name} is already retired", status=409, code="agent_already_retired"
            )
        store.stop_agent_deployments(agent["id"])
        store.insert_audit(
            actor=actor,
            action="agent.retire",
            object_type="agent",
            object_id=f"{tenant}/{name}",
            detail={"retired_at": retired["retired_at"].isoformat()},
            source_ip=source_ip,
        )
    return {"tenant": tenant, "name": name, "retired_at": retired["retired_at"]}


def rollback_version(
    *,
    tenant: str,
    name: str,
    semver: str,
    actor: str,
    env: str = "prod",
    source_ip: str | None = None,
) -> dict:
    """Hedef sürümün manifestinden yeni bir sürüm açar ve terfi ettirir.

    Mevcut sürüm satırı değişmez; rollback de yeni sürüm açmakla yapılır. Eval
    kanıtı hedeften kopyalanır, kapı yine sunucuda koşar. Kanıtın `subject` bloğu
    hedefin manifestini gösterdiği için o hash yeni sürümde kabul edilir ve denetime yazılır.
    """
    version = _require_version(tenant, name, semver)
    agent = store.get_agent(tenant, name)
    if not agent:
        raise RegistryError(
            f"{tenant}/{name} is not registered", status=404, code="agent_not_found"
        )
    if agent["retired_at"]:
        raise RegistryError(
            "a retired agent cannot be rolled back", status=409, code="agent_retired"
        )
    active = store.get_active_deployment(agent["id"], env)
    if active and active["id"] == version["id"]:
        raise RegistryError(
            f"{semver} is already active in {env}", status=409, code="already_active"
        )
    if version["state"] in ("blocked", "draft"):
        raise RegistryError(
            f"cannot roll back to a {version['state']} version",
            status=409,
            code="invalid_transition",
        )
    if not version.get("eval_result"):
        raise RegistryError(
            "target version has no eval result to carry over",
            status=409,
            code="no_eval_to_rollback",
        )

    new_semver = next_patch([row["semver"] for row in store.list_versions(agent["id"])])
    manifest = AgentManifest.model_validate({**version["manifest_json"], "version": new_semver})
    created = create_version(
        tenant=tenant, name=name, manifest=manifest, actor=actor, source_ip=source_ip
    )
    subject_hash = rollback_subject(
        version, json.loads(manifest.canonical_json()), store.was_published(version["id"])
    )
    if subject_hash:
        store.set_carried_eval(
            created["id"], subject_hash, attestation_hash(version["eval_result"])
        )
    validate_version(
        tenant=tenant,
        name=name,
        semver=new_semver,
        eval_result=version["eval_result"],
        actor=actor,
        source_ip=source_ip,
    )
    store.insert_audit(
        actor=actor,
        action="version.rollback",
        object_type="version",
        object_id=f"{tenant}/{name}@{new_semver}",
        after_hash=created["manifest_hash"],
        detail={"from": semver, "to": new_semver, "env": env, "eval_subject_hash": subject_hash},
        source_ip=source_ip,
    )
    promoted = promote_version(
        tenant=tenant, name=name, semver=new_semver, actor=actor, env=env, source_ip=source_ip
    )
    return {"rolled_back_from": semver, **promoted}


def transition(
    *, tenant: str, name: str, semver: str, target: str, actor: str, source_ip: str | None = None
) -> dict:
    with transaction():
        version = _require_version(tenant, name, semver)
        try:
            check_transition(version["state"], target)
        except TransitionError as exc:
            raise RegistryError(str(exc), status=409, code="invalid_transition") from exc
        store.set_state(version["id"], target)
        if target in ("deprecated", "retired", "blocked"):
            store.stop_deployments(version["id"])
        store.insert_audit(
            actor=actor,
            action=f"version.{target}",
            object_type="version",
            object_id=f"{tenant}/{name}@{semver}",
            after_hash=version["manifest_hash"],
            detail={"from": version["state"], "to": target},
            source_ip=source_ip,
        )
    return {"semver": semver, "state": target, "previous_state": version["state"]}
