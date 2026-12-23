"""Metrik, kapsama ve operasyon raporu sorguları."""

from typing import Any

from ..db import connection


def coverage_snapshot(tenant: str | None = None, hours: int = 24) -> dict:
    """Son `hours` saatte attest edilen aktif deployment oranı."""
    tenant_filter = " AND a.tenant = %s" if tenant else ""
    params: list[Any] = [tenant] if tenant else []
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            f"""SELECT count(*) AS n
                  FROM deployment d JOIN agent a ON a.id = d.agent_id
                 WHERE d.status = 'active' AND a.retired_at IS NULL{tenant_filter}""",
            params,
        )
        active = cur.fetchone()["n"]

        cur.execute(
            f"""SELECT count(DISTINCT r.run_id) AS total,
                       count(DISTINCT (r.agent_id, r.env)) AS covered
                  FROM runtime_attestation r JOIN agent a ON a.id = r.agent_id
                 WHERE r.reported_at > now() - (%s * interval '1 hour'){tenant_filter}""",
            [hours, *params],
        )
        row = cur.fetchone()

    covered = row["covered"] or 0
    return {
        "active_deployments": active,
        "attested_deployments": covered,
        "attestations": row["total"] or 0,
        "coverage_ratio": (covered / active) if active else 0.0,
    }


def resolve_counts(tenant: str | None = None) -> dict[str, int]:
    """Audit'teki `version.resolve` olaylarını ortama göre sayar."""
    sql = (
        "SELECT detail->>'env' AS env, count(*) AS n FROM audit_event "
        "WHERE action = 'version.resolve' AND detail ? 'env'"
    )
    params: list[Any] = []
    if tenant:
        sql += " AND detail->>'tenant' = %s"
        params.append(tenant)
    sql += " GROUP BY 1"
    with connection() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return {row["env"]: row["n"] for row in cur.fetchall()}


def metrics_snapshot(tenant: str | None = None) -> dict:
    """Prometheus için sayaçlar: ajan, sürüm durumu, deployment, bayat sürüm."""
    where = " WHERE a.tenant = %s" if tenant else ""
    params: list[Any] = [tenant] if tenant else []
    with connection() as conn, conn.cursor() as cur:
        cur.execute(f"SELECT count(*) AS n FROM agent a{where}", params)
        agents = cur.fetchone()["n"]

        cur.execute(
            f"""SELECT v.state, count(*) AS n
                FROM agent_version v JOIN agent a ON a.id = v.agent_id{where}
                GROUP BY v.state""",
            params,
        )
        versions = {row["state"]: row["n"] for row in cur.fetchall()}

        cur.execute(
            f"""SELECT d.env, count(*) AS n
                FROM deployment d JOIN agent a ON a.id = d.agent_id
                WHERE d.status = 'active'{(" AND a.tenant = %s") if tenant else ""}
                GROUP BY d.env""",
            params,
        )
        deployments = {row["env"]: row["n"] for row in cur.fetchall()}

        cur.execute(
            f"""SELECT count(*) AS n FROM agent_version v JOIN agent a ON a.id = v.agent_id
                WHERE v.state = 'active' AND v.state_changed_at < now() - interval '90 days'
                {(" AND a.tenant = %s") if tenant else ""}""",
            params,
        )
        stale = cur.fetchone()["n"]

        cur.execute(
            f"""SELECT count(*) AS n FROM agent_version v JOIN agent a ON a.id = v.agent_id
                WHERE v.state = 'blocked'{(" AND a.tenant = %s") if tenant else ""}""",
            params,
        )
        blocked = cur.fetchone()["n"]

    return {
        "agents": agents,
        "versions": versions,
        "deployments": deployments,
        "stale_active": stale,
        "blocked": blocked,
    }


def report_snapshot(tenant: str | None = None) -> dict:
    """Operasyon raporu: durum dağılımı, kapsama, sahipsiz/bayat ajanlar."""
    metrics = metrics_snapshot(tenant)
    coverage = coverage_snapshot(tenant)
    tenant_filter = " AND a.tenant = %s" if tenant else ""
    params: list[Any] = [tenant] if tenant else []
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            f"""SELECT count(*) AS n
                  FROM agent a
                  LEFT JOIN agent_version v ON v.agent_id = a.id AND v.state = 'active'
                 WHERE v.id IS NULL{tenant_filter}""",
            params,
        )
        no_active = cur.fetchone()["n"]
        cur.execute(
            f"""SELECT count(*) AS n
                  FROM agent a
                  LEFT JOIN team_catalog t
                    ON t.name = a.owner_team AND (t.tenant = '*' OR t.tenant = a.tenant)
                 WHERE t.name IS NULL{tenant_filter}""",
            params,
        )
        unowned = cur.fetchone()["n"]
    return {**metrics, "coverage": coverage, "orphan_no_active": no_active, "unowned": unowned}


def attestation_outcomes(tenant: str | None = None, hours: int = 24) -> dict[str, int]:
    """Son N saatteki koşuların sonucu; parçalı koşu son parçasının sonucuyla bir kez sayılır."""
    sql = (
        "SELECT DISTINCT ON (r.run_id) r.outcome FROM runtime_attestation r "
        "JOIN agent a ON a.id = r.agent_id "
        "WHERE r.reported_at > now() - make_interval(hours => %s)"
    )
    params: list[Any] = [hours]
    if tenant:
        sql += " AND a.tenant = %s"
        params.append(tenant)
    sql = (
        f"SELECT outcome, count(*) AS n FROM ({sql} ORDER BY r.run_id, r.attempt DESC) latest "
        "GROUP BY 1 ORDER BY 1"
    )
    with connection() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return {row["outcome"]: row["n"] for row in cur.fetchall()}
