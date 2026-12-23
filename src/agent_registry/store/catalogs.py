"""Araç, model ve ekip katalogları + etki analizi."""

from typing import Any

from psycopg.types.json import Jsonb

from ..db import connection


def upsert_tool(
    tenant: str,
    name: str,
    owner: str,
    description: str = "",
    *,
    schema_hash: str | None = None,
    required_scopes: list[str] | None = None,
    server: str | None = None,
    kind: str | None = None,
    data_class: str | None = None,
    production: bool | None = None,
    version: str | None = None,
    untrusted_output: bool | None = None,
    reversible: bool | None = None,
) -> None:
    """Sahip/açıklama her zaman yazılır; onay alanları yalnızca verilirse değişir.

    `COALESCE` bilinçli: bir aracın sahibini düzeltmek, onaylanmış şema hash'ini
    sessizce silmemeli. Onayı kaldırmanın yolu `clear_tool_approval`.
    """
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO tool_catalog
                   (tenant, name, owner, description, schema_hash, required_scopes, server,
                    kind, data_class, production, version, untrusted_output, reversible)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (tenant, name) DO UPDATE
                 SET owner = EXCLUDED.owner,
                     description = EXCLUDED.description,
                     schema_hash = COALESCE(EXCLUDED.schema_hash, tool_catalog.schema_hash),
                     required_scopes = COALESCE(
                         EXCLUDED.required_scopes, tool_catalog.required_scopes
                     ),
                     server = COALESCE(EXCLUDED.server, tool_catalog.server),
                     kind = COALESCE(EXCLUDED.kind, tool_catalog.kind),
                     data_class = COALESCE(EXCLUDED.data_class, tool_catalog.data_class),
                     production = COALESCE(EXCLUDED.production, tool_catalog.production),
                     version = COALESCE(EXCLUDED.version, tool_catalog.version),
                     untrusted_output = COALESCE(
                         EXCLUDED.untrusted_output, tool_catalog.untrusted_output
                     ),
                     reversible = COALESCE(EXCLUDED.reversible, tool_catalog.reversible)""",
            (
                tenant,
                name,
                owner,
                description,
                schema_hash,
                Jsonb(required_scopes) if required_scopes is not None else None,
                server,
                kind,
                data_class,
                production,
                version,
                untrusted_output,
                reversible,
            ),
        )


def clear_tool_approval(tenant: str, name: str) -> bool:
    """Şema onayını geri alır. Kayıt yoksa False döner."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """UPDATE tool_catalog
                  SET schema_hash = NULL, required_scopes = NULL
                WHERE tenant = %s AND name = %s""",
            (tenant, name),
        )
        return cur.rowcount > 0


def list_tools(tenant: str | None = None) -> list[dict]:
    """Kiracıya özel + global araçlar; aynı adda kiracı kaydı globali gölgeler.

    Son şema gözlemi (`observed_hash`, `observed_at`, `fingerprint`) kayda eklenir: onaylı
    hash ile canlı sunucunun sunduğu hash ayrıştığında `drift` TRUE döner, yani kayma
    arayüzde ve katalog okumasında görünür — bir sonraki kilidin yazılmasını beklemez.
    """
    columns = (
        "t.name, t.owner, t.description, t.tenant, t.schema_hash, t.required_scopes, t.server, "
        "t.kind, t.data_class, t.production, t.version, t.untrusted_output, t.reversible"
    )
    latest = """LEFT JOIN LATERAL (
                   SELECT o.schema_hash, o.observed_at, o.fingerprint,
                          o.server AS observed_server
                     FROM tool_observation o
                    WHERE o.tenant = t.tenant AND o.tool = t.name
                    ORDER BY o.observed_at DESC
                    LIMIT 1
                 ) obs ON TRUE"""
    drift = """(obs.schema_hash IS NOT NULL AND t.schema_hash IS NOT NULL
                AND obs.schema_hash <> t.schema_hash) AS drift"""
    if tenant and tenant != "*":
        sql = f"""SELECT DISTINCT ON (t.name) {columns},
                         obs.schema_hash AS observed_hash, obs.observed_at,
                         obs.fingerprint, obs.observed_server, {drift}
                    FROM tool_catalog t
                    {latest}
                   WHERE t.tenant IN ('*', %s)
                   ORDER BY t.name, (t.tenant = %s) DESC"""
        params: tuple = (tenant, tenant)
    else:
        sql = f"""SELECT {columns}, obs.schema_hash AS observed_hash, obs.observed_at,
                         obs.fingerprint, obs.observed_server, {drift}
                    FROM tool_catalog t
                    {latest}
                   WHERE t.tenant = '*'
                   ORDER BY t.name"""
        params = ()
    with connection() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def upsert_model(
    tenant: str,
    name: str,
    provider: str,
    note: str = "",
    *,
    version: str | None = None,
    released_at: str | None = None,
    rolling: bool = False,
) -> None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO model_catalog
                   (tenant, name, provider, note, version, released_at, rolling)
               VALUES (%s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (tenant, name) DO UPDATE
                 SET provider = EXCLUDED.provider, note = EXCLUDED.note,
                     version = COALESCE(EXCLUDED.version, model_catalog.version),
                     released_at = COALESCE(EXCLUDED.released_at, model_catalog.released_at),
                     rolling = EXCLUDED.rolling""",
            (tenant, name, provider, note, version, released_at, rolling),
        )


def list_models(tenant: str | None = None) -> list[dict]:
    if tenant and tenant != "*":
        sql = """SELECT DISTINCT ON (name) name, provider, note, tenant,
                        version, released_at, rolling
                   FROM model_catalog
                  WHERE tenant IN ('*', %s)
                  ORDER BY name, (tenant = %s) DESC"""
        params: tuple = (tenant, tenant)
    else:
        sql = (
            "SELECT name, provider, note, tenant, version, released_at, rolling "
            "FROM model_catalog WHERE tenant = '*' ORDER BY name"
        )
        params = ()
    with connection() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def upsert_team(tenant: str, name: str, on_call: str, allowed_scopes: list[str]) -> None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO team_catalog (tenant, name, on_call, allowed_scopes)
               VALUES (%s, %s, %s, %s)
               ON CONFLICT (tenant, name) DO UPDATE
                 SET on_call = EXCLUDED.on_call, allowed_scopes = EXCLUDED.allowed_scopes""",
            (tenant, name, on_call, Jsonb(allowed_scopes)),
        )


def list_teams(tenant: str | None = None) -> dict[str, dict]:
    if tenant and tenant != "*":
        sql = """SELECT DISTINCT ON (name) name, on_call, allowed_scopes, tenant
                   FROM team_catalog
                  WHERE tenant IN ('*', %s)
                  ORDER BY name, (tenant = %s) DESC"""
        params: tuple = (tenant, tenant)
    else:
        sql = (
            "SELECT name, on_call, allowed_scopes, tenant FROM team_catalog "
            "WHERE tenant = '*' ORDER BY name"
        )
        params = ()
    with connection() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return {row["name"]: row for row in cur.fetchall()}


def agent_versions_using(kind: str, value: str, tenant: str | None = None) -> list[dict]:
    """Etki analizi: verilen aracı/modeli aktif sürümünde kullanan ajanlar."""
    if kind == "tools":
        condition = "jsonb_exists(v.manifest_json->'tools', %s)"
    elif kind == "skills":
        condition = "jsonb_exists(v.manifest_json->'skills', %s)"
    elif kind == "models":
        condition = (
            "(v.manifest_json->'model_policy'->>'primary' = %s "
            "OR v.manifest_json->'model_policy'->>'escalate_to' = %s)"
        )
    else:
        raise ValueError(f"bilinmeyen katalog türü: {kind}")
    filters = ["v.state = 'active'", condition]
    params: list[Any] = [value, value] if kind == "models" else [value]
    if tenant and tenant != "*":
        filters.append("a.tenant = %s")
        params.append(tenant)
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            f"""SELECT a.tenant, a.name, a.owner_team, v.semver
                FROM agent_version v JOIN agent a ON a.id = v.agent_id
                WHERE {" AND ".join(filters)}
                ORDER BY a.tenant, a.name""",
            params,
        )
        return cur.fetchall()


def insert_tool_observation(
    tenant: str,
    tool: str,
    schema_hash: str,
    *,
    server: str | None = None,
    fingerprint: str | None = None,
    observed_by: str | None = None,
) -> dict:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO tool_observation
                   (tenant, tool, schema_hash, server, fingerprint, observed_by)
               VALUES (%s, %s, %s, %s, %s, %s)
               RETURNING id, tenant, tool, schema_hash, server, fingerprint,
                         observed_by, observed_at""",
            (tenant, tool, schema_hash, server, fingerprint, observed_by),
        )
        return cur.fetchone()


def tool_observations(tenant: str, tool: str, limit: int = 20) -> list[dict]:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT id, schema_hash, server, fingerprint, observed_by, observed_at
                 FROM tool_observation
                WHERE tenant = %s AND tool = %s
                ORDER BY observed_at DESC, id DESC
                LIMIT %s""",
            (tenant, tool, limit),
        )
        return cur.fetchall()


def get_tool(tenant: str, name: str) -> dict | None:
    """Tek araç kaydı — onaylı hash ile karşılaştırmak için."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT name, tenant, schema_hash, required_scopes FROM tool_catalog "
            "WHERE name = %s AND tenant IN ('*', %s) "
            "ORDER BY (tenant = %s) DESC LIMIT 1",
            (name, tenant, tenant),
        )
        return cur.fetchone()
