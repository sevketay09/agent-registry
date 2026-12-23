"""Policy-as-code: aktif kurallar manifeste uygulanır.

Kurallar (hepsi opsiyonel):
- `require_human_gate_for_criticality`: bu kritiklikteki ajan human_gate taşımalı
- `max_budget_usd_per_task`: model bütçesi bu değeri aşamaz
- `max_latency_p95_ms`: manifestin p95 hedefi bu değeri aşamaz
- `deny_tools`: bu araçlar manifestte bulunamaz
- `allow_tools`: yalnız bu araçlar kullanılabilir (allow-list)
- `deny_models`: bu modeller manifestte bulunamaz
- `max_data_scopes`: manifest en fazla bu kadar veri kapsamı isteyebilir
- `min_success_rate`: eval başarı oranı en az bu değer olmalı
- `require_attestation`: eval sonucu imzalı olmalı
- `require_package_digest`: manifest `package_digest` taşımalı
- `require_eval_subject`: eval sonucu `subject.manifest_hash` ile bu sürüme ait olduğunu söylemeli
- `required_approvals_for_criticality`: kritikliğe göre zorunlu onay sayısı
- `approvals_on_content_change`: yalnız içerik alanları değişen terfi onay beklemesin mi
  (varsayılan `true` — onay her zaman; `false` açık bir tercihtir)
- `max_previous_version_resolve_hours`: `resolve?version=` ile eski bir sürüm, ardılı
  yayınlandıktan sonra en fazla bu kadar saat çözülebilir (yazılmazsa 24; en sıkı politika kazanır)
- `reversible_write_without_approval_envs`: bu ortamlarda geri alınabilir bir yazma, ihraç edilen
  politikada kural 3 onayı istemez (varsayılan: ister). Ayarı yazan her politika ortamı saymalı
- `required_approver_roles`: değişen yetki alanına göre onaylayanın taşıması gereken roller
  (ör. `{"cloud_allowed": ["security", "compliance"]}`)

Kural adları yazılırken doğrulanır (`validate_rules`): `max_budget_usd_per_taskk` gibi bir yazım
hatası sessizce yok sayılmaz, 422 döner. Böylece değerlendirme tarafında bilinmeyen anahtar kalmaz.
"""

from __future__ import annotations

import hashlib
from typing import Any

from .artifacts import canonical_bytes
from .manifest import AgentManifest

KNOWN_RULES = {
    "require_human_gate_for_criticality",
    "max_budget_usd_per_task",
    "max_latency_p95_ms",
    "deny_tools",
    "allow_tools",
    "deny_models",
    "max_data_scopes",
    "min_success_rate",
    "require_attestation",
    "required_approvals_for_criticality",
    "approvals_on_content_change",
    "require_package_digest",
    "require_eval_subject",
    "required_approver_roles",
    "max_previous_version_resolve_hours",
    "reversible_write_without_approval_envs",
}

DEFAULT_PREVIOUS_VERSION_RESOLVE_HOURS = 24

# Bir sürümün "yetkisini" tanımlayan manifest alanları. Bunlardan biri değiştiyse terfi bir
# yetki değişikliğidir ve insan onayı ister; yalnız öteki alanlar (amaç, eval, SLA, sürüm no)
# değiştiyse içerik değişikliğidir. Prompt manifestte değil — docket prompt saklamaz; bu sınıf
# manifestin görebildiği kadarıdır.
AUTHORITY_FIELDS = (
    "allowed_callers",
    "cloud_allowed",
    "data_scopes",
    "human_gate",
    "model_policy",
    "owner",
    "pilot_groups",
    "skills",
    "tenant",
    "tools",
)


def _normalized(manifest: AgentManifest | dict) -> dict:
    if isinstance(manifest, AgentManifest):
        return manifest.model_dump(mode="json", exclude_none=True)
    return {k: v for k, v in manifest.items() if v is not None}


def manifest_changes(previous: dict | None, candidate: AgentManifest | dict) -> list[str]:
    """Yetki alanlarında değişenler (sıralı). İlk sürümde (önceki yok) hepsi değişmiş sayılır."""
    if not previous:
        return sorted(AUTHORITY_FIELDS)
    old, new = _normalized(previous), _normalized(candidate)
    changed: list[str] = []
    for field in AUTHORITY_FIELDS:
        if field == "cloud_allowed":
            if bool(old.get(field)) != bool(new.get(field)):
                changed.append(field)
        elif old.get(field) != new.get(field):
            changed.append(field)
    return changed


def content_change_needs_approval(policies: list[dict]) -> bool:
    """İçerik değişikliği onay ister mi? Yalnız açık bir `false` (ve `true` diyen yoksa) atlatır."""
    values = [
        p["rules"].get("approvals_on_content_change")
        for p in policies
        if "approvals_on_content_change" in p["rules"]
    ]
    if not values:
        return True
    return any(value is True for value in values)


def previous_version_resolve_hours(policies: list[dict]) -> float:
    return min(
        (
            p["rules"]["max_previous_version_resolve_hours"]
            for p in policies
            if "max_previous_version_resolve_hours" in p["rules"]
        ),
        default=DEFAULT_PREVIOUS_VERSION_RESOLVE_HOURS,
    )


def required_roles_for_change(policies: list[dict], changed_fields: list[str]) -> list[str]:
    """Değişen alanlara göre onaylarda bulunması gereken roller (birleşim, sıralı)."""
    roles: set[str] = set()
    for policy in policies:
        mapping = policy["rules"].get("required_approver_roles") or {}
        for field in changed_fields:
            roles.update(mapping.get(field) or [])
    return sorted(roles)


def policy_hash(rules: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(rules)).hexdigest()


def validate_rules(rules: Any) -> list[str]:
    """Kural kümesini yazım/şekil açısından denetler; sorun listesi döner (boşsa geçerli)."""
    if not isinstance(rules, dict) or not rules:
        return ["rules must be a non-empty object"]
    problems: list[str] = []
    unknown = sorted(set(rules) - KNOWN_RULES)
    if unknown:
        problems.append(f"unknown rule(s): {unknown}")

    def _numbers(key: str, *, low: float | None = None, high: float | None = None) -> None:
        value = rules.get(key)
        if value is None:
            return
        if isinstance(value, bool) or not isinstance(value, int | float):
            problems.append(f"{key} must be a number")
        elif low is not None and value < low:
            problems.append(f"{key} must be >= {low}")
        elif high is not None and value > high:
            problems.append(f"{key} must be <= {high}")

    def _string_list(key: str) -> None:
        value = rules.get(key)
        if value is None:
            return
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            problems.append(f"{key} must be a list of strings")

    _numbers("max_budget_usd_per_task", low=0)
    _numbers("max_latency_p95_ms", low=1)
    _numbers("max_data_scopes", low=0)
    _numbers("max_previous_version_resolve_hours", low=0)
    _numbers("min_success_rate", low=0, high=1)
    for key in (
        "deny_tools",
        "allow_tools",
        "deny_models",
        "require_human_gate_for_criticality",
        "reversible_write_without_approval_envs",
    ):
        _string_list(key)
    approvals = rules.get("required_approvals_for_criticality")
    if approvals is not None and (
        not isinstance(approvals, dict)
        or not all(
            isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool) and v >= 1
            for k, v in approvals.items()
        )
    ):
        problems.append("required_approvals_for_criticality must map criticality to an int >= 1")
    for key in ("require_attestation", "require_package_digest", "require_eval_subject"):
        if key in rules and not isinstance(rules[key], bool):
            problems.append(f"{key} must be a boolean")
    if "approvals_on_content_change" in rules and not isinstance(
        rules["approvals_on_content_change"], bool
    ):
        problems.append("approvals_on_content_change must be a boolean")
    if "required_approver_roles" in rules:
        mapping = rules["required_approver_roles"]
        if not isinstance(mapping, dict) or not all(
            isinstance(field, str)
            and isinstance(roles, list)
            and roles
            and all(isinstance(role, str) and role for role in roles)
            for field, roles in mapping.items()
        ):
            problems.append("required_approver_roles must map a changed field to a list of roles")
    return problems


def combined_hash(policies: list[dict]) -> str | None:
    """Aktif politikaların kimlik+hash birleşimi (promotion kaydında görünür)."""
    if not policies:
        return None
    joined = "|".join(
        sorted(f"{p['tenant']}/{p['name']}@{p['version']}:{p['hash']}" for p in policies)
    )
    return "sha256:" + hashlib.sha256(joined.encode("utf-8")).hexdigest()


def evaluate(
    rules: dict,
    manifest: AgentManifest,
    agent: dict | None,
    success_rate: float | None = None,
) -> list[str]:
    """Kuralları manifeste (ve varsa eval kanıtına) uygular; problem listesi döner."""
    problems: list[str] = []

    criticality = (agent or {}).get("criticality")
    required_for = rules.get("require_human_gate_for_criticality") or []
    if criticality in required_for and not manifest.human_gate:
        problems.append(f"criticality {criticality} requires human_gate")

    max_budget = rules.get("max_budget_usd_per_task")
    if max_budget is not None:
        budget = manifest.model_policy.budget_usd_per_task
        if budget > float(max_budget):
            problems.append(f"budget {budget} exceeds policy maximum {max_budget}")

    max_latency = rules.get("max_latency_p95_ms")
    if max_latency is not None:
        latency = manifest.model_policy.max_latency_p95_ms
        if latency > float(max_latency):
            problems.append(f"p95 latency {latency} ms exceeds policy maximum {max_latency} ms")

    denied = set(rules.get("deny_tools") or [])
    blocked = sorted(denied & set(manifest.tools))
    if blocked:
        problems.append(f"denied tools: {blocked}")

    allowed = rules.get("allow_tools")
    if allowed is not None:
        outside = sorted(set(manifest.tools) - set(allowed))
        if outside:
            problems.append(f"tools outside the allow-list: {outside}")

    denied_models = set(rules.get("deny_models") or [])
    used_models = {
        model
        for model in (manifest.model_policy.primary, manifest.model_policy.escalate_to)
        if model
    }
    blocked_models = sorted(denied_models & used_models)
    if blocked_models:
        problems.append(f"denied models: {blocked_models}")

    max_scopes = rules.get("max_data_scopes")
    if max_scopes is not None and len(manifest.data_scopes) > int(max_scopes):
        problems.append(
            f"{len(manifest.data_scopes)} data scopes exceed policy maximum {max_scopes}"
        )

    if rules.get("require_package_digest") and not manifest.effective_package_digest:
        problems.append("package_digest is required")

    min_rate = rules.get("min_success_rate")
    if min_rate is not None:
        if success_rate is None:
            problems.append(f"policy requires success_rate >= {min_rate} but no eval result exists")
        elif success_rate < float(min_rate):
            problems.append(f"success_rate {success_rate} is below policy minimum {min_rate}")

    return problems


def required_approvals(policies: list[dict], agent: dict | None, default: int) -> int:
    """Politikalar global onay sayısını yalnız yukarı taşıyabilir."""
    required = default
    criticality = (agent or {}).get("criticality")
    if not criticality:
        return required
    for policy in policies:
        mapping = policy["rules"].get("required_approvals_for_criticality") or {}
        if criticality in mapping:
            required = max(required, int(mapping[criticality]))
    return required
