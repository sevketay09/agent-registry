"""Şeffaflık defteri: denetim izinin Merkle kökü ve dahil etme kanıtı.

Veritabanı trigger'ı `UPDATE`/`DELETE`'i reddeder, ama trigger'ı düşürebilen bir
süper yönetici tarihçeyi yeniden yazabilir. Bunu *imkânsız* yapmanın yolu, kökü
dışarıya yayımlamak: herkes elindeki kaydı köke kadar doğrulayabilir, sonradan
eklenen ya da değiştirilen bir satır kökü değiştirir.

Tasarım bilinçli olarak küçük:

- yaprak = audit satırının kanonik JSON'u (id, actor, action, object, hash'ler, ts; sürüm 2'de
  `detail`in özeti)
- iç düğüm = sha256("node:" + sol + sağ); tek kalan düğüm yukarı taşınır (RFC 6962 tarzı)
- kanıt = kardeş hash'lerin yönüyle listesi; `verify_inclusion` kökü yeniden üretir
- kök, registry'nin imza anahtarıyla imzalanır: `{tree_size, root_hash, signed_at}`

Kanıtlar: dahil etme (`inclusion_proof`) "bu satır bu kökte" der; tutarlılık
(`consistency_proof`, RFC 9162 §2.1.4.2) "yeni kök eskisinin ön eki" der — böylece
aletin silinmediği iki kök arasında gösterilir. Kapsam dışı: kayıt (append-only log)
sunucusu ve dışarıya kök yayımlama; onlar operasyonel kontrollerdir (`docs/operations.md`).
"""

from __future__ import annotations

import hmac
import json
from collections.abc import Callable
from datetime import UTC
from hashlib import sha256
from typing import Any

LEAF_PREFIX = "leaf:"
# Yeni satırların yaprak sürümü (sql/033).
LEAF_VERSION = 2
NODE_PREFIX = "node:"
EMPTY_ROOT = "sha256:" + sha256(b"empty").hexdigest()


def _detail_hash(detail: Any) -> str | None:
    if detail is None:
        return None
    body = json.dumps(detail, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + sha256(body.encode("utf-8")).hexdigest()


def leaf_payload(row: dict[str, Any]) -> dict[str, Any]:
    """Yaprağın içeriği; satırdan ya da daha önce üretilmiş bir yapraktan.

    Satırın `leaf_version` kolonu hesabı seçer. 1 (eski satırlar): `detail` yaprakta yok.
    2: `detail`in kanonik sha256'sı (`detail_hash`) yaprakta, `ts` UTC. Sürüm 2 bir satır
    `detail` okunmadan verilirse `KeyError`: sessizce boş özet üretilmez.
    """
    version = int(row.get("leaf_version") or 1)
    if version not in (1, LEAF_VERSION):
        raise ValueError(f"unknown leaf version: {version}")
    ts = row["ts"]
    if hasattr(ts, "isoformat"):
        ts = (ts.astimezone(UTC) if version == LEAF_VERSION else ts).isoformat()
    payload = {
        "id": int(row["id"]),
        "actor": row["actor"],
        "action": row["action"],
        "object_type": row["object_type"],
        "object_id": row["object_id"],
        "before_hash": row.get("before_hash"),
        "after_hash": row.get("after_hash"),
        "ts": str(ts),
    }
    if version == LEAF_VERSION:
        payload["leaf_version"] = version
        payload["detail_hash"] = (
            _detail_hash(row["detail"]) if "detail" in row else row["detail_hash"]
        )
    elif "detail" not in row and "detail_hash" in row:
        payload["detail_hash"] = row["detail_hash"]
    return payload


def leaf_hash(row: dict[str, Any]) -> str:
    body = json.dumps(leaf_payload(row), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + sha256((LEAF_PREFIX + body).encode("utf-8")).hexdigest()


def matching_leaf(row: dict[str, Any], stored_hash: str) -> dict[str, Any] | None:
    """Satırın, saklı düğümü üreten yaprağı; hiçbiri üretmiyorsa None (satır değişmiş).

    Eski satırların iki biçimi var: yayınlanan sürümler `detail_hash` anahtarını hiç yazmadı,
    sonraki bir ara sürüm boş yazdı. Kök hangisiyle kurulduysa o geçerli kalır.
    """
    payload = leaf_payload(row)
    candidates = [payload]
    if "leaf_version" not in payload:
        candidates.append({**payload, "detail_hash": None})
    return next((c for c in candidates if leaf_hash(c) == stored_hash), None)


def _node(left: str, right: str) -> str:
    return "sha256:" + sha256((NODE_PREFIX + left + "|" + right).encode("utf-8")).hexdigest()


# Düğüm tabanlı ağaç ve store aynı birleştirmeyi kullanır; genel ad.
node_hash = _node


def _levels(leaves: list[str]) -> list[list[str]]:
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        current = levels[-1]
        merged = [
            _node(current[i], current[i + 1]) if i + 1 < len(current) else current[i]
            for i in range(0, len(current), 2)
        ]
        levels.append(merged)
    return levels


def merkle_root(leaves: list[str]) -> str:
    if not leaves:
        return EMPTY_ROOT
    return _levels(leaves)[-1][0]


def inclusion_proof(leaves: list[str], index: int) -> list[dict[str, str]]:
    if not 0 <= index < len(leaves):
        raise IndexError(f"leaf index {index} is outside a tree of size {len(leaves)}")

    proof: list[dict[str, str]] = []
    levels = _levels(leaves)
    position = index
    for level in levels[:-1]:
        if position % 2 == 1:
            proof.append({"side": "left", "hash": level[position - 1]})
        elif position + 1 < len(level):
            proof.append({"side": "right", "hash": level[position + 1]})
        position //= 2
    return proof


def verify_inclusion(leaf: str, index: int, proof: list[dict[str, str]], root: str) -> bool:
    node = leaf
    for step in proof:
        sibling = step.get("hash", "")
        if step.get("side") == "left":
            node = _node(sibling, node)
        elif step.get("side") == "right":
            node = _node(node, sibling)
        else:
            return False
    return hmac.compare_digest(node, root)


def root_payload(tree_size: int, root_hash: str, signed_at: str) -> str:
    return json.dumps(
        {"tree_size": tree_size, "root_hash": root_hash, "signed_at": signed_at},
        sort_keys=True,
        separators=(",", ":"),
    )


def _subtree_hash(leaves: list[str], start: int, size: int) -> str:
    """`leaves[start:start+size]` aralığının Merkle kökü (kendi içinde dengeli)."""
    if size == 1:
        return leaves[start]
    split = 1
    while split * 2 < size:
        split *= 2
    return _node(
        _subtree_hash(leaves, start, split),
        _subtree_hash(leaves, start + split, size - split),
    )


def _consistent_subproof(m: int, leaves: list[str], start: int, size: int, complete: bool):
    if m == size:
        if complete:
            return []
        return [_subtree_hash(leaves, start, size)]

    split = 1
    while split * 2 < size:
        split *= 2

    if m <= split:
        return [
            *_consistent_subproof(m, leaves, start, split, complete),
            _subtree_hash(leaves, start + split, size - split),
        ]
    return [
        *_consistent_subproof(m - split, leaves, start + split, size - split, False),
        _subtree_hash(leaves, start, split),
    ]


def consistency_proof(leaves: list[str], from_size: int) -> list[str]:
    """`from_size` ağacının bugünkü ağaca dahil olduğunu kanıtlayan düğümler.

    Kanıt "eski kök yeni kökün ön eki" der; boş liste iki ağacın aynı olduğu
    anlamına gelir.
    """
    if not 1 <= from_size <= len(leaves):
        raise IndexError(f"from_size {from_size} is outside a tree of size {len(leaves)}")
    if from_size == len(leaves):
        return []
    return _consistent_subproof(from_size, leaves, 0, len(leaves), True)


def verify_consistency(
    from_size: int,
    from_root: str,
    to_size: int,
    to_root: str,
    proof: list[str],
) -> bool:
    """RFC 9162 §2.1.4.2 doğrulaması: eski kök, yeni kökün ön eki mi?"""
    if from_size < 1 or to_size < from_size:
        return False
    if from_size == to_size:
        return not proof and hmac.compare_digest(from_root, to_root)

    path = list(proof)
    if from_size & (from_size - 1) == 0:  # tam kuvvet: eski kök yolun başında
        path = [from_root, *path]
    if not path:
        return False

    fn, sn = from_size - 1, to_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1

    old_node = new_node = path[0]
    for node in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            old_node = _node(node, old_node)
            new_node = _node(node, new_node)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            new_node = _node(new_node, node)
        fn >>= 1
        sn >>= 1

    return (
        sn == 0
        and hmac.compare_digest(old_node, from_root)
        and hmac.compare_digest(new_node, to_root)
    )


# -- düğüm tabanlı ağaç (kalıcı şeffaflık defteri) ------------------------------
#
# Aşağıdaki fonksiyonlar yaprakları bellekte tutmaz: bir (seviye, sıra) düğümünü
# `get(level, idx)` ile okurlar. Şekil, yukarıdaki dizi tabanlı ağaçla birebir aynıdır
# (tam bloklar düğüm olarak saklanır, eksik sağ kenar okuma anında birleştirilir);
# test_transparency bunu her boyut için karşılaştırır.

GetNode = Callable[[int, int], str]


def _need(get: GetNode, level: int, idx: int) -> str:
    value = get(level, idx)
    if value is None:
        raise KeyError(f"transparency node ({level}, {idx}) is missing")
    return value


def range_root(start: int, end: int, get: GetNode) -> str:
    """`[start, end)` aralığının RFC 6962 kökü.

    Aralık hizalı tam bloklara ayrılır (soldan büyükten küçüğe), sağdan sola birleştirilir:
    `node(blok1, node(blok2, ...))` — ağaç dizisinin verdiği şeklin aynısı.
    """
    blocks: list[tuple[int, int]] = []
    position = start
    while position < end:
        remaining = end - position
        alignment = (
            (position & -position).bit_length() - 1 if position else remaining.bit_length() - 1
        )
        level = min(alignment, remaining.bit_length() - 1)
        blocks.append((level, position >> level))
        position += 1 << level
    root = _need(get, *blocks[-1])
    for level, idx in reversed(blocks[:-1]):
        root = _node(_need(get, level, idx), root)
    return root


def root_from_nodes(size: int, get: GetNode) -> str:
    if size == 0:
        return EMPTY_ROOT
    return range_root(0, size, get)


def inclusion_proof_from_nodes(size: int, index: int, get: GetNode) -> list[dict[str, str]]:
    if not 0 <= index < size:
        raise IndexError(f"leaf index {index} is outside a tree of size {size}")
    proof: list[dict[str, str]] = []
    for level in range((size - 1).bit_length()):
        block = 1 << level
        position = index >> level
        if position % 2 == 1:
            proof.append({"side": "left", "hash": _need(get, level, position - 1)})
        elif (position + 1) * block < size:
            right = range_root((position + 1) * block, min((position + 2) * block, size), get)
            proof.append({"side": "right", "hash": right})
    return proof


def _consistent_subproof_nodes(
    m: int, start: int, size: int, complete: bool, get: GetNode
) -> list[str]:
    if m == size:
        return [] if complete else [range_root(start, start + size, get)]
    split = 1
    while split * 2 < size:
        split *= 2
    if m <= split:
        return [
            *_consistent_subproof_nodes(m, start, split, complete, get),
            range_root(start + split, start + size, get),
        ]
    return [
        *_consistent_subproof_nodes(m - split, start + split, size - split, False, get),
        range_root(start, start + split, get),
    ]


def consistency_proof_from_nodes(size: int, from_size: int, get: GetNode) -> list[str]:
    if not 1 <= from_size <= size:
        raise IndexError(f"from_size {from_size} is outside a tree of size {size}")
    if from_size == size:
        return []
    return _consistent_subproof_nodes(from_size, 0, size, True, get)
