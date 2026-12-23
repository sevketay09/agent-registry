"""Deployment'lar ve çalışma zamanı attestation'ı."""

from typing import Any

from ..db import connection
from .common import _one


def insert_deployment(
    *,
    version_id: int,
    agent_id: int,
    env: str,
    deployed_by: str,
    config_hash: str | None,
    region: str = "default",
    status: str = "active",
    canary_weight: int = 0,
) -> dict:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO deployment
                 (version_id, agent_id, env, region, config_hash, deployed_by,
                  status, canary_weight)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
               RETURNING id, env, region, status, canary_weight, deployed_at""",
            (
                version_id,
                agent_id,
                env,
                region,
                config_hash,
                deployed_by,
                status,
                canary_weight,
            ),
        )
        return cur.fetchone()


def get_active_deployment(agent_id: int, env: str, region: str | None = None) -> dict | None:
    """Bir ajanın belirli ortam (ve varsa bölge) içindeki aktif sürümü."""
    region_filter = " AND d.region = %s" if region else ""
    params: list[Any] = [agent_id, env]
    if region:
        params.append(region)
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            f"""SELECT v.*, d.region, d.canary_weight
                  FROM deployment d
                  JOIN agent_version v ON v.id = d.version_id
                 WHERE d.agent_id = %s AND d.env = %s AND d.status = 'active'
                   AND v.state NOT IN ('retired', 'blocked'){region_filter}
                 ORDER BY d.deployed_at DESC
                 LIMIT 1""",
            params,
        )
        return _one(cur)


def is_live(version_id: int, env: str, region: str | None = None) -> bool:
    """Tam olarak bu sürüm ortamda çalışıyor mu? Boşaltılan sürümün işleri de sürer."""
    region_filter = " AND d.region = %s" if region else ""
    params: list[Any] = [version_id, env]
    if region:
        params.append(region)
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            f"""SELECT 1
                  FROM deployment d
                  JOIN agent_version v ON v.id = d.version_id
                 WHERE d.version_id = %s AND d.env = %s
                   AND d.status IN ('active', 'canary', 'draining')
                   AND v.state NOT IN ('retired', 'blocked'){region_filter}
                 LIMIT 1""",
            params,
        )
        return cur.fetchone() is not None


def live_versions(env: str, *, tenant: str | None = None, region: str | None = None) -> list[dict]:
    """Ortamda çalışan sürümler; `is_live` ile aynı ölçüt."""
    sql = """SELECT DISTINCT a.tenant, a.name AS agent, v.semver AS version
               FROM deployment d
               JOIN agent_version v ON v.id = d.version_id
               JOIN agent a ON a.id = d.agent_id
              WHERE d.env = %s AND d.status IN ('active', 'canary', 'draining')
                AND v.state NOT IN ('retired', 'blocked') AND a.retired_at IS NULL"""
    params: list[Any] = [env]
    if tenant:
        sql += " AND a.tenant = %s"
        params.append(tenant)
    if region:
        sql += " AND d.region = %s"
        params.append(region)
    with connection() as conn, conn.cursor() as cur:
        cur.execute(sql + " ORDER BY a.tenant, a.name, v.semver", params)
        return cur.fetchall()


def get_canary_deployment(agent_id: int, env: str, region: str) -> dict | None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT v.*, d.region, d.canary_weight
                 FROM deployment d
                 JOIN agent_version v ON v.id = d.version_id
                WHERE d.agent_id = %s AND d.env = %s AND d.region = %s
                  AND d.status = 'canary'
                  AND v.state NOT IN ('retired', 'blocked')
                ORDER BY d.deployed_at DESC
                LIMIT 1""",
            (agent_id, env, region),
        )
        return _one(cur)


def stop_env_deployments(agent_id: int, env: str, region: str | None = None) -> None:
    """Aynı ortam (ve varsa bölge) içindeki aktif + canary deployment'ları kapatır."""
    region_filter = " AND region = %s" if region else ""
    params: list[Any] = [agent_id, env]
    if region:
        params.append(region)
    with connection() as conn, conn.cursor() as cur:
        sql = (
            "UPDATE deployment SET status = 'stopped' "
            "WHERE agent_id = %s AND env = %s AND status IN ('active', 'canary')" + region_filter
        )
        cur.execute(sql, params)


def stop_canary_deployments(agent_id: int, env: str, region: str) -> None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """UPDATE deployment SET status = 'stopped'
                WHERE agent_id = %s AND env = %s AND region = %s AND status = 'canary'""",
            (agent_id, env, region),
        )


def stop_deployments(version_id: int) -> None:
    """Bir sürümün tüm ortamlardaki deployment'larını kapatır."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE deployment SET status = 'stopped' "
            "WHERE version_id = %s AND status IN ('active', 'canary')",
            (version_id,),
        )


def insert_attestation(
    *,
    agent_id: int,
    version_id: int,
    tenant: str,
    env: str,
    region: str,
    manifest_hash: str,
    run_id: str,
    reported_by: str,
    outcome: str = "unknown",
    error_code: str | None = None,
    cost_usd: float | None = None,
    subject_type: str | None = None,
    subject: str | None = None,
    attempt: int = 1,
) -> dict | None:
    """(run_id, attempt) tekildir; aynı parça tekrar bildirilirse None döner.

    Bir run_id tek ajana aittir: başka ajanın run_id'sine parça eklenemez.
    """
    with connection() as conn, conn.cursor() as cur:
        # Aynı run_id'yi iki ajan aynı anda bildirirse kontrol ile ekleme arası kapalı kalır.
        cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (run_id,))
        cur.execute(
            "SELECT 1 FROM runtime_attestation WHERE run_id = %s AND agent_id <> %s LIMIT 1",
            (run_id, agent_id),
        )
        if cur.fetchone():
            return None
        cur.execute(
            """INSERT INTO runtime_attestation
                 (agent_id, version_id, tenant, env, region, manifest_hash, run_id,
                reported_by, outcome, error_code, cost_usd, subject_type, subject, attempt)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (run_id, attempt) DO NOTHING
               RETURNING id, reported_at""",
            (
                agent_id,
                version_id,
                tenant,
                env,
                region,
                manifest_hash,
                run_id,
                reported_by,
                outcome,
                error_code,
                cost_usd,
                subject_type,
                subject,
                attempt,
            ),
        )
        return cur.fetchone()


def list_deployments(agent_id: int) -> list[dict]:
    """Ajanın bütün ortam/bölge dağıtımları — UI'ın "şu an nerede ne var" sorusu."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT d.env, d.region, d.status, d.deployed_by, d.deployed_at,
                      v.semver, v.id AS version_id
                 FROM deployment d
                 JOIN agent_version v ON v.id = d.version_id
                WHERE d.agent_id = %s
                ORDER BY d.env, d.region, d.deployed_at DESC""",
            (agent_id,),
        )
        return cur.fetchall()


def get_deployment(agent_id: int, env: str, region: str = "default") -> dict | None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT * FROM deployment
                WHERE agent_id = %s AND env = %s AND region = %s
                ORDER BY deployed_at DESC LIMIT 1""",
            (agent_id, env, region),
        )
        return cur.fetchone()


def set_deployment_status(agent_id: int, env: str, region: str, status: str) -> dict | None:
    """Aktif deployment'ın durumunu değiştirir (draining = resolve artık seçmez)."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """UPDATE deployment SET status = %s
                WHERE agent_id = %s AND env = %s AND region = %s AND status = 'active'
                RETURNING id, env, region, status, version_id""",
            (status, agent_id, env, region),
        )
        return cur.fetchone()


def failover_counts(tenant: str | None = None, hours: int = 24) -> dict[str, int]:
    """Son N saatte hangi bölgeden hangi bölgeye düşüldü."""
    sql = (
        "SELECT detail->>'requested_region' AS requested, detail->>'region' AS served, "
        "count(*) AS n FROM audit_event "
        "WHERE action = 'version.resolve' AND detail->>'fallback' = 'true'"
    )
    params: list[Any] = []
    if tenant:
        sql += " AND detail->>'tenant' = %s"
        params.append(tenant)
    sql += " GROUP BY 1, 2 ORDER BY 1, 2"
    with connection() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return {f"{row['requested']}->{row['served']}": row["n"] for row in cur.fetchall()}


def get_published_deployment(version_id: int, env: str, region: str) -> dict | None:
    """Sürümün bu ortam/bölgedeki son yayını ve ondan sonra yayınlanan ilk ardılın zamanı.

    Canary canlı sürümün ardılı sayılmaz; yalnız başka bir canary'nin yerine geçer.
    """
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT d.status,
                      (SELECT min(n.deployed_at) FROM deployment n
                        WHERE n.agent_id = d.agent_id AND n.env = d.env AND n.region = d.region
                          AND n.version_id <> d.version_id AND n.deployed_at > d.deployed_at
                          AND (n.canary_weight = 0 OR d.canary_weight > 0)) AS superseded_at
                 FROM deployment d
                WHERE d.version_id = %s AND d.env = %s AND d.region = %s
                  AND d.status <> 'failed'
                ORDER BY d.deployed_at DESC, d.id DESC
                LIMIT 1""",
            (version_id, env, region),
        )
        return cur.fetchone()


def was_published(version_id: int) -> bool:
    with connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT 1 FROM deployment WHERE version_id = %s LIMIT 1", (version_id,))
        return cur.fetchone() is not None
