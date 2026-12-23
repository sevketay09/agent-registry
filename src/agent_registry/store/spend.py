"""Harcama özeti: attestation satırlarındaki maliyetten türetilir (tek kaynak koşu kaydı)."""

from datetime import datetime
from typing import Any

from ..db import connection


def _window(since: datetime | None, until: datetime | None) -> tuple[str, list[Any]]:
    clause = ""
    params: list[Any] = []
    if since is not None:
        clause += " AND ra.reported_at >= %s"
        params.append(since)
    if until is not None:
        clause += " AND ra.reported_at < %s"
        params.append(until)
    return clause, params


def spend_rows(
    *,
    tenant: str,
    since: datetime | None = None,
    until: datetime | None = None,
) -> list[dict]:
    """Ajan × model kırılımı; model adı sürümün manifest'inden okunur."""
    window, params = _window(since, until)
    sql = f"""
        SELECT a.name                                            AS agent,
               v.manifest_json #>> '{{model_policy,primary}}'    AS model,
               COUNT(DISTINCT ra.run_id)                         AS runs,
               COALESCE(SUM(ra.cost_usd), 0)::float8             AS cost_usd,
               COUNT(DISTINCT ra.run_id) FILTER (WHERE ra.outcome = 'aborted') AS aborted,
               COUNT(DISTINCT ra.run_id) FILTER (WHERE ra.outcome = 'error')   AS errors,
               COUNT(DISTINCT ra.run_id) FILTER (WHERE ra.cost_usd IS NULL)    AS unpriced
          FROM runtime_attestation ra
          JOIN agent a         ON a.id = ra.agent_id
          JOIN agent_version v ON v.id = ra.version_id
         WHERE ra.tenant = %s{window}
      GROUP BY a.name, v.manifest_json #>> '{{model_policy,primary}}'
      ORDER BY cost_usd DESC, runs DESC
    """
    with connection() as conn, conn.cursor() as cur:
        cur.execute(sql, [tenant, *params])
        return cur.fetchall()


def spend_total(
    *,
    tenant: str,
    since: datetime | None = None,
    until: datetime | None = None,
) -> dict:
    window, params = _window(since, until)
    sql = f"""
        SELECT COUNT(DISTINCT ra.run_id)                         AS runs,
               COALESCE(SUM(ra.cost_usd), 0)::float8             AS cost_usd,
               COUNT(DISTINCT ra.run_id) FILTER (WHERE ra.cost_usd IS NULL) AS unpriced_runs,
               MIN(ra.reported_at)                               AS first_run,
               MAX(ra.reported_at)                               AS last_run
          FROM runtime_attestation ra
         WHERE ra.tenant = %s{window}
    """
    with connection() as conn, conn.cursor() as cur:
        cur.execute(sql, [tenant, *params])
        return cur.fetchone()
