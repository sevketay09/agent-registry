"""Şeffaflık kökü, dahil etme ve tutarlılık kanıtı (API katmanı).

Kök her istekte yeniden *hesaplanır* — ama tüm defter baştan değil: ağaç düğümleri
`transparency_node` tablosunda kalıcıdır, istek yalnız yeni audit satırlarını ekler
(tipik olarak sıfır) ve kökü O(log n) düğümden kurar. Önbelleğe alınmış bir kök
saklanmaz: arkasına satır eklendiğinde bayat kök yalan söylerdi; kalıcı olan ağacın
kendisidir, kök her seferinde ondan türetilir.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import TypeVar

from .. import store
from ..config import get_settings
from ..signers import get_signer
from ..store.transparency import TreeDiverged
from ..transparency import (
    GetNode,
    consistency_proof_from_nodes,
    inclusion_proof_from_nodes,
    leaf_hash,
    matching_leaf,
    node_hash,
    root_from_nodes,
    root_payload,
)
from .common import RegistryError

_T = TypeVar("_T")


class _Nodes:
    """Düğüm erişimci: hesap önce hangi düğümlere dokunacağını sahte bir okumayla toplar,
    sonra hepsini tek sorguda getirir (düğüm başına bir gidiş-dönüş olmasın)."""

    def __init__(self) -> None:
        self._cache: dict[tuple[int, int], str] = {}

    def get(self, level: int, idx: int) -> str:
        return self._cache[(level, idx)]

    def run(self, compute: Callable[[GetNode], _T]) -> _T:
        planned: list[tuple[int, int]] = []

        def probe(level: int, idx: int) -> str:
            planned.append((level, idx))
            return "sha256:" + "0" * 64

        compute(probe)
        missing = [key for key in dict.fromkeys(planned) if key not in self._cache]
        if missing:
            loaded = store.nodes_many(missing)
            for key in missing:
                if key not in loaded:
                    raise RegistryError(
                        f"transparency node {key} is missing",
                        status=503,
                        code="transparency_log_diverged",
                    )
            self._cache.update(loaded)
        return compute(self.get)


def _snapshot() -> tuple[int, _Nodes]:
    try:
        size = store.sync_tree(leaf_hash, node_hash, matching_leaf)
    except TreeDiverged as exc:
        raise RegistryError(
            f"transparency log diverged from audit trail: {exc}",
            status=503,
            code="transparency_log_diverged",
        ) from exc
    return size, _Nodes()


def _signed_root(size: int, nodes: _Nodes) -> dict:
    root_hash = nodes.run(lambda get: root_from_nodes(size, get))
    signed_at = datetime.now(UTC).isoformat()
    signature = get_signer(get_settings()).sign(root_payload(size, root_hash, signed_at))
    return {
        "tree_size": size,
        "root_hash": root_hash,
        "signed_at": signed_at,
        "signature": signature,
    }


def root() -> dict:
    size, nodes = _snapshot()
    return _signed_root(size, nodes)


def proof(audit_id: int) -> dict:
    size, nodes = _snapshot()
    index = store.leaf_index(audit_id)
    row = store.audit_row(audit_id) if index is not None else None
    if index is None or row is None:
        raise RegistryError(
            f"audit event {audit_id} does not exist", status=404, code="audit_not_found"
        )
    stored = nodes.run(lambda get: get(0, index))
    leaf = matching_leaf(row, stored)
    if leaf is None:
        raise RegistryError(
            f"audit event {audit_id} no longer matches its transparency leaf",
            status=503,
            code="transparency_log_diverged",
        )
    return {
        "audit_id": audit_id,
        "index": index,
        "leaf": leaf,
        "leaf_hash": stored,
        "proof": nodes.run(lambda get: inclusion_proof_from_nodes(size, index, get)),
        **_signed_root(size, nodes),
    }


def consistency(from_size: int) -> dict:
    """Eski kökün bugünkü kökün ön eki olduğunu kanıtlar.

    `from_root` istemcinin sakladığı kökle karşılaştırılır: aynıysa aradaki
    satırlar silinmemiş, yalnız eklenmiştir.
    """
    size, nodes = _snapshot()
    if not 1 <= from_size <= size:
        raise RegistryError(
            f"from_size {from_size} is outside a tree of size {size}",
            status=422,
            code="invalid_from_size",
        )
    from_root, proof = nodes.run(
        lambda get: (
            root_from_nodes(from_size, get),
            consistency_proof_from_nodes(size, from_size, get),
        )
    )
    return {
        "from_size": from_size,
        "from_root": from_root,
        "proof": proof,
        **_signed_root(size, nodes),
    }


def archive_seal(rows: list[dict], tree_size: int) -> dict:
    """Arşiv satırlarını imzalı köke bağlayan kanıt: yaprak öneki ve tutarlılık yolu.

    `unsealed_ids`: ağaca hiç girmemiş satırlar (yalnız bu sürümden önce oluşabilirdi).
    """
    prefix = store.leaves_upto(max(row["id"] for row in rows), tree_size) if rows else []
    sealed = {audit_id for audit_id, _ in prefix}
    proof = (
        _Nodes().run(lambda get: consistency_proof_from_nodes(tree_size, len(prefix), get))
        if prefix
        else []
    )
    return {
        "tree_prefix": [list(leaf) for leaf in prefix],
        "consistency": proof,
        "unsealed_ids": [row["id"] for row in rows if row["id"] not in sealed],
    }
