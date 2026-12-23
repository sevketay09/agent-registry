"""Append-only denetim izi: yazma, okuma, arşiv ve dışa aktarım."""

from typing import Any

from psycopg.types.json import Jsonb

from ..db import connection
from ..transparency import LEAF_VERSION

# Denetim yazarları bunu paylaşımlı tutar (commit'e kadar); ağaç kuran, sıradaki kimlikleri
# okumadan önce münhasır alır. Böylece küçük kimlikli bir satır ağacın gerisinde kalamaz.
AUDIT_WRITE_LOCK_KEY = 0x41554454  # 'AUDT'


def insert_audit(
    *,
    actor: str,
    action: str,
    object_type: str,
    object_id: str,
    before_hash: str | None = None,
    after_hash: str | None = None,
    detail: dict | None = None,
    source_ip: str | None = None,
) -> None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock_shared(%s)", (AUDIT_WRITE_LOCK_KEY,))
        cur.execute(
            """INSERT INTO audit_event
                 (actor, action, object_type, object_id, before_hash, after_hash, detail, source_ip,
                  leaf_version)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                actor,
                action,
                object_type,
                object_id,
                before_hash,
                after_hash,
                Jsonb(detail) if detail is not None else None,
                source_ip,
                LEAF_VERSION,
            ),
        )


def audit_export(
    tenant: str | None = None,
    since=None,
    until=None,
    limit: int = 10_000,
) -> list[dict]:
    """Uyum dışa aktarımı: tenant, olayın detail'inden veya object_id önekinden."""
    sql = "SELECT * FROM audit_event WHERE 1 = 1"
    params: list[Any] = []
    if tenant and tenant != "*":
        sql += " AND (detail->>'tenant' = %s OR split_part(object_id, '/', 1) = %s)"
        params.extend([tenant, tenant])
    if since is not None:
        sql += " AND ts >= %s"
        params.append(since)
    if until is not None:
        sql += " AND ts <= %s"
        params.append(until)
    sql += " ORDER BY id LIMIT %s"
    params.append(limit)
    with connection() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def audit_events_before(before, limit: int = 10_000) -> list[dict]:
    """Arşivleme için verilen zamandan önceki olaylar; kayıtlar silinmez."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM audit_event WHERE ts < %s ORDER BY id LIMIT %s",
            (before, limit),
        )
        return cur.fetchall()


def audit_events(
    object_type: str | None = None,
    object_id: str | None = None,
    limit: int = 100,
    before_id: int | None = None,
    since=None,
    until=None,
    tenant: str | None = None,
) -> list[dict]:
    sql = "SELECT * FROM audit_event WHERE 1 = 1"
    params: list[Any] = []
    if tenant and tenant != "*":
        # audit_event'te tenant kolonu yok: olay ya detail'inde taşır ya da object_id önekinde.
        sql += " AND (detail->>'tenant' = %s OR split_part(object_id, '/', 1) = %s)"
        params.extend([tenant, tenant])
    if object_type:
        sql += " AND object_type = %s"
        params.append(object_type)
    if object_id:
        sql += " AND object_id = %s"
        params.append(object_id)
    if before_id is not None:
        sql += " AND id < %s"
        params.append(before_id)
    if since is not None:
        sql += " AND ts >= %s"
        params.append(since)
    if until is not None:
        sql += " AND ts <= %s"
        params.append(until)
    sql += " ORDER BY id DESC LIMIT %s"
    params.append(limit)
    with connection() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def audit_tree_rows() -> list[dict]:
    """Şeffaflık defteri için tüm satırlar, id sırasıyla (kanonik yaprak sırası)."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT id, actor, action, object_type, object_id,
                      before_hash, after_hash, ts, detail, leaf_version
                 FROM audit_event ORDER BY id"""
        )
        return cur.fetchall()
