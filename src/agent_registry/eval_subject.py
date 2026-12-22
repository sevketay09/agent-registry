"""Eval kanıtındaki `subject` bloğu: kanıt hangi sürüm için üretildi?"""

from __future__ import annotations

from collections.abc import Collection
from typing import Any

from .eval_attestation import attestation_hash


def carried_subject(version: dict[str, Any], eval_result: dict[str, Any] | None) -> str | None:
    """Rollback'le devralınan `manifest_hash`; yalnız taşınan kanıtın kendisi için."""
    if not eval_result or version.get("carried_eval_hash") != attestation_hash(eval_result):
        return None
    return version.get("eval_subject_hash")


def same_but_for_version(left: dict[str, Any], right: dict[str, Any]) -> bool:
    """İki manifest yalnız sürüm numarasında mı ayrılıyor? Boş liste yazılmamışla aynıdır."""

    def content(manifest: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in manifest.items() if k != "version" and v not in (None, [])}

    return content(left) == content(right)


def subject_problem(
    eval_result: dict[str, Any], accepted_hashes: Collection[str | None], *, required: bool
) -> str | None:
    """None = sorun yok. Bildirilen `subject` kural kapalıyken de yanlış olamaz."""
    subject = eval_result.get("subject")
    if subject is None:
        return "eval result has no subject; policy requires one" if required else None
    claimed = subject.get("manifest_hash") if isinstance(subject, dict) else None
    if claimed is None or claimed not in accepted_hashes:
        return f"eval subject manifest_hash {claimed!r} is not this version's manifest_hash"
    return None


def rollback_subject(
    version: dict[str, Any], new_manifest: dict[str, Any], published: bool
) -> str | None:
    """Rollback'te kanıtla devralınacak `manifest_hash`; devir yoksa None.

    Kanıt yalnız sürüm numarası dışında aynı manifeste taşınır; `subject` taşımayan eski
    kanıt ayrıca hedefin daha önce yayınlanmış olmasını ister.
    """
    evidence = version["eval_result"]
    if not same_but_for_version(version["manifest_json"], new_manifest):
        return None
    if not (evidence.get("subject") or published):
        return None
    return carried_subject(version, evidence) or version["manifest_hash"]
