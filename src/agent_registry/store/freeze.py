"""Dondurma (freeze) kayıtları: append-only olaylar, türetilmiş durum görünümü."""

from typing import Any

from ..db import connection


def record_revocation(
    *,
    tenant: str,
    name: str,
    frozen: bool,
    reason: str | None,
    actor: str,
    scope_type: str = "agent",
    scope_value: str | None = None,
) -> dict:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO revocation_event
                 (tenant, name, frozen, reason, actor, scope_type, scope_value)
               VALUES (%s, %s, %s, %s, %s, %s, %s)
               RETURNING *""",
            (tenant, name, frozen, reason, actor, scope_type, scope_value),
        )
        row = cur.fetchone()
    assert row is not None
    return row


def freeze_state(*, tenant: str, name: str) -> dict | None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM agent_freeze_state WHERE tenant = %s AND name = %s",
            (tenant, name),
        )
        return cur.fetchone()


def active_freezes(*, tenant: str | None = None) -> list[dict]:
    sql = "SELECT * FROM agent_freeze_state WHERE frozen = true"
    params: list[Any] = []
    if tenant:
        sql += " AND tenant = %s"
        params.append(tenant)
    sql += " ORDER BY tenant, name"
    with connection() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def revocations_since(
    cursor: int, limit: int = 500, *, upto: int, all_scopes: bool = False
) -> list[dict]:
    """`(cursor, upto]` aralığı. Kapsamlı satırlar istenmedikçe dönmez: kapsam bilmeyen bir
    istemci onları "ajan donduruldu/çözüldü" diye okurdu."""
    columns = "id, tenant, name, frozen, reason, actor, ts"
    if all_scopes:
        columns += ", scope_type, scope_value"
    where = "" if all_scopes else " AND scope_type = 'agent'"
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            f"""SELECT {columns} FROM revocation_event
                 WHERE id > %s AND id <= %s{where} ORDER BY id LIMIT %s""",
            (cursor, upto, min(limit, 1000)),
        )
        return cur.fetchall()


def max_revocation_id() -> int:
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT COALESCE(MAX(id), 0) AS cursor FROM revocation_event")
        row = cur.fetchone()
    return int(row["cursor"]) if row else 0


def create_unfreeze_request(
    *, tenant: str, agent: str, requested_by: str, reason: str | None, expires_at
) -> dict:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO unfreeze_request (tenant, agent, requested_by, reason, expires_at)
               VALUES (%s, %s, %s, %s, %s)
               RETURNING *""",
            (tenant, agent, requested_by, reason, expires_at),
        )
        row = cur.fetchone()
    assert row is not None
    return row


def open_unfreeze_request(tenant: str, agent: str) -> dict | None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT * FROM unfreeze_request
                WHERE tenant = %s AND agent = %s AND status = 'pending'
                ORDER BY id DESC LIMIT 1""",
            (tenant, agent),
        )
        return cur.fetchone()


def get_unfreeze_request(request_id: int) -> dict | None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM unfreeze_request WHERE id = %s", (request_id,))
        return cur.fetchone()


def close_unfreeze_request(
    request_id: int, status: str, *, approved_by: str | None = None
) -> dict | None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """UPDATE unfreeze_request
                  SET status = %s,
                      approved_by = COALESCE(%s, approved_by),
                      approved_at = CASE WHEN %s = 'approved' THEN now() ELSE approved_at END
                WHERE id = %s AND status = 'pending'
                RETURNING *""",
            (status, approved_by, status, request_id),
        )
        return cur.fetchone()


def scoped_freeze_state(
    *, tenant: str, name: str, scope_type: str, scope_value: str | None
) -> dict | None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT * FROM revocation_event
                WHERE tenant = %s AND name = %s AND scope_type = %s
                  AND scope_value IS NOT DISTINCT FROM %s
                ORDER BY id DESC LIMIT 1""",
            (tenant, name, scope_type, scope_value),
        )
        return cur.fetchone()


def create_scoped_unfreeze_request(
    *,
    tenant: str,
    agent: str,
    scope_type: str,
    scope_value: str | None,
    requested_by: str,
    reason: str | None,
    expires_at,
) -> dict:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO scoped_unfreeze_request
                 (tenant, agent, scope_type, scope_value, requested_by, reason, expires_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s)
               RETURNING *""",
            (tenant, agent, scope_type, scope_value, requested_by, reason, expires_at),
        )
        row = cur.fetchone()
    assert row is not None
    return row


def open_scoped_unfreeze_request(
    tenant: str, agent: str, scope_type: str, scope_value: str | None
) -> dict | None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT * FROM scoped_unfreeze_request
                WHERE tenant = %s AND agent = %s AND scope_type = %s
                  AND scope_value IS NOT DISTINCT FROM %s AND status = 'pending'
                ORDER BY id DESC LIMIT 1""",
            (tenant, agent, scope_type, scope_value),
        )
        return cur.fetchone()


def get_scoped_unfreeze_request(request_id: int) -> dict | None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM scoped_unfreeze_request WHERE id = %s", (request_id,))
        return cur.fetchone()


def close_scoped_unfreeze_request(
    request_id: int, status: str, *, approved_by: str | None = None
) -> None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """UPDATE scoped_unfreeze_request
                  SET status = %s,
                      approved_by = COALESCE(%s, approved_by),
                      approved_at = CASE WHEN %s = 'approved' THEN now() ELSE approved_at END
                WHERE id = %s AND status = 'pending'""",
            (status, approved_by, status, request_id),
        )
