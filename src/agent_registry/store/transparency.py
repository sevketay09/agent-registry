"""Şeffaflık ağacının kalıcı düğümleri ve eşitleme.

`sync_tree` audit_event'te ağaçta henüz olmayan satırları (id > son yaprağın audit_id'si)
sırayla ekler: her yaprak için seviye 0 düğümü, ardından sağ çocuk olduğu sürece ebeveyn —
yani yalnız tam alt ağaçlar. Tipik çağrıda yeni satır yoktur ve iş bir bölge kilidi
(`pg_advisory_xact_lock`) + tek indeks okumasıdır.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import cast

from ..db import connection, pool
from .audit import AUDIT_WRITE_LOCK_KEY

# 'TREE' — şeffaflık ağacına yazan tek süreç olmayı sağlayan transaction kilidi.
TREE_LOCK_KEY = 0x54524545


class TreeDiverged(RuntimeError):
    """Ağacın son yaprağı audit_event ile uyuşmuyor (satır değiştirilmiş ya da silinmiş)."""


_ROW = """SELECT id, actor, action, object_type, object_id,
                 before_hash, after_hash, ts, detail, leaf_version
            FROM audit_event"""


def _settled_audit_id() -> int:
    """Bu kimliğe kadar her denetim satırı ya commit edildi ya da hiç olmayacak.

    Kendi kısa transaction'ında: yazarlar yalnız bu okuma süresince bekler, ağaç kurulurken değil.
    """
    with pool().connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_WRITE_LOCK_KEY,))
        cur.execute("SELECT COALESCE(max(id), 0) AS id FROM audit_event")
        return int(cast(dict, cur.fetchone())["id"])


def sync_tree(
    leaf_hash: Callable[[dict], str],
    node: Callable[[str, str], str],
    matches: Callable[[dict, str], object],
) -> int:
    """Eksik yaprakları ağaca ekler ve güncel yaprak sayısını döndürür."""
    upto = _settled_audit_id()
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(%s)", (TREE_LOCK_KEY,))
        cur.execute(
            """SELECT idx, audit_id, hash FROM transparency_node
                WHERE level = 0 ORDER BY idx DESC LIMIT 1"""
        )
        last = cur.fetchone()
        if last is None:
            next_idx, last_audit = 0, 0
        else:
            next_idx, last_audit = int(last["idx"]) + 1, int(last["audit_id"])
            cur.execute(f"{_ROW} WHERE id = %s", (last_audit,))
            head = cur.fetchone()
            if head is None or not matches(head, last["hash"]):
                raise TreeDiverged(
                    f"audit event {last_audit} no longer matches the transparency leaf "
                    f"at index {last['idx']}"
                )

        cur.execute(f"{_ROW} WHERE id > %s AND id <= %s ORDER BY id", (last_audit, upto))
        rows = cur.fetchall()

        leaves: list[tuple[int, int, str, int]] = []
        parents: list[tuple[int, int, str]] = []
        # Sol kardeş her zaman bu partide hesaplanmıştır: yapraklar sırayla eklenir, bir
        # düğümün sol kardeşi ya bu partide ya da önceki partide (düğüm tablosunda) tamdır.
        known: dict[tuple[int, int], str] = {}
        for row in rows:
            level, position = 0, next_idx
            value = leaf_hash(row)
            leaves.append((position, int(row["id"]), value, row["leaf_version"]))
            known[(0, next_idx)] = value
            while position % 2 == 1:
                sibling = known.get((level, position - 1))
                if sibling is None:
                    cur.execute(
                        "SELECT hash FROM transparency_node WHERE level = %s AND idx = %s",
                        (level, position - 1),
                    )
                    found = cur.fetchone()
                    if found is None:
                        raise TreeDiverged(
                            f"transparency node ({level}, {position - 1}) is missing"
                        )
                    sibling = found["hash"]
                value = node(sibling, value)
                level, position = level + 1, position // 2
                known[(level, position)] = value
                parents.append((level, position, value))
            next_idx += 1
        if leaves:
            cur.executemany(
                """INSERT INTO transparency_node (level, idx, audit_id, hash, leaf_version)
                   VALUES (0, %s, %s, %s, %s)""",
                leaves,
            )
            cur.executemany(
                """INSERT INTO transparency_node (level, idx, audit_id, hash)
                   VALUES (%s, %s, NULL, %s)""",
                parents,
            )
        return next_idx


def nodes_many(keys: list[tuple[int, int]]) -> dict[tuple[int, int], str]:
    """Verilen (seviye, sıra) düğümlerinin hash'leri — tek sorgu, var olanlar."""
    if not keys:
        return {}
    levels = [level for level, _ in keys]
    indices = [idx for _, idx in keys]
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT level, idx, hash FROM transparency_node
                WHERE (level, idx) IN (
                    SELECT level, idx FROM unnest(%s::int[], %s::bigint[]) AS t(level, idx)
                )""",
            (levels, indices),
        )
        return {(int(row["level"]), int(row["idx"])): row["hash"] for row in cur.fetchall()}


def leaf_index(audit_id: int) -> int | None:
    """Denetim olayının ağaçtaki yaprak sırası; yoksa None."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT idx FROM transparency_node WHERE level = 0 AND audit_id = %s",
            (audit_id,),
        )
        row = cur.fetchone()
        return None if row is None else int(row["idx"])


def audit_row(audit_id: int) -> dict | None:
    """Kanıtın yaprağını üretmek için tek denetim satırı."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            f"{_ROW} WHERE id = %s",
            (audit_id,),
        )
        return cur.fetchone()


def leaves_upto(audit_id: int, size: int) -> list[tuple[int, str]]:
    """`size` boyutlu ağacın, `audit_id`ye kadarki yaprak öneki: (audit_id, hash)."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT audit_id, hash FROM transparency_node
                WHERE level = 0 AND idx < %s AND audit_id <= %s ORDER BY idx""",
            (size, audit_id),
        )
        return [(int(row["audit_id"]), row["hash"]) for row in cur.fetchall()]
