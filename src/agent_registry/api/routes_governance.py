"""Katalog, policy ve webhook uçları."""

from typing import Literal

from fastapi import APIRouter, Query, Request, Response

from .. import service, store
from ..auth import require_role, require_tenant
from ..config import get_settings
from ..service import RegistryError
from .deps import PrincipalDep, catalog_tenant, list_tenant
from .schemas import (
    McpServerIn,
    ModelIn,
    PolicyIn,
    SkillIn,
    TeamIn,
    ToolIn,
    ToolObservationIn,
    WebhookIn,
)

router = APIRouter()


@router.put("/v1/catalogs/tools/{name}")
def upsert_tool(
    name: str,
    body: ToolIn,
    principal: PrincipalDep,
    tenant: str | None = Query(default=None),
):
    require_role(principal, "publisher", "security")
    if body.schema_hash and body.required_scopes is None:
        # Onay, şemayı sabitlemekle bitmiyor: aracın neye eriştiğini de söylemek zorunda.
        # Sessiz bir onay, kapının o aracı "bedava" saymasına yol açıyordu.
        raise RegistryError(
            "an approval must declare what the tool needs; send required_scopes: [] "
            "when it needs none",
            status=422,
            code="approval_incomplete",
        )
    target = catalog_tenant(principal, tenant)
    if body.server and store.get_server(target, body.server) is None:
        raise RegistryError(
            f"MCP server {body.server!r} is not registered; register it first "
            "(PUT /v1/catalogs/servers/{name})",
            status=422,
            code="unknown_server",
        )
    store.upsert_tool(
        target,
        name,
        body.owner,
        body.description,
        schema_hash=body.schema_hash,
        required_scopes=body.required_scopes,
        server=body.server,
        kind=body.kind,
        data_class=body.data_class,
        production=body.production,
        version=body.version,
        untrusted_output=body.untrusted_output,
        reversible=body.reversible,
    )
    store.insert_audit(
        actor=principal.actor,
        action="catalog.tool.upsert",
        object_type="tool",
        object_id=name,
        detail={
            "owner": body.owner,
            "tenant": target,
            "schema_hash": body.schema_hash,
            "required_scopes": body.required_scopes,
            "server": body.server,
            "kind": body.kind,
            "data_class": body.data_class,
            "production": body.production,
            **{
                key: value
                for key, value in (
                    ("untrusted_output", body.untrusted_output),
                    ("reversible", body.reversible),
                )
                if value is not None
            },
            "version": body.version,
        },
    )
    return {
        "tenant": target,
        "name": name,
        "owner": body.owner,
        "description": body.description,
        "schema_hash": body.schema_hash,
        "required_scopes": body.required_scopes,
        "server": body.server,
    }


@router.post("/v1/catalogs/tools/{name}/observations", status_code=201)
def record_tool_observation(
    name: str,
    body: ToolObservationIn,
    principal: PrincipalDep,
    tenant: str | None = Query(default=None),
):
    """Runtime, sunucudan okuduğu şema hash'ini bildirir; onaydan ayrıksa drift yazılır."""
    require_role(principal, "runtime", "publisher", "security")
    target = catalog_tenant(principal, tenant)
    return service.record_observation(
        target,
        name,
        body.schema_hash,
        actor=principal.actor,
        server=body.server,
        fingerprint=body.fingerprint,
    )


@router.get("/v1/catalogs/tools/{name}/observations")
def list_tool_observations(
    name: str,
    principal: PrincipalDep,
    tenant: str | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=200),
):
    require_role(principal, "publisher", "security")
    target = catalog_tenant(principal, tenant)
    return service.observations(target, name, limit)


@router.delete("/v1/catalogs/tools/{name}/approval")
def revoke_tool_approval(
    name: str,
    principal: PrincipalDep,
    tenant: str | None = Query(default=None),
):
    """Şema onayını geri alır: onaylanmamış araçla ajan çalıştırılamaz."""
    require_role(principal, "publisher", "security")
    target = catalog_tenant(principal, tenant)
    cleared = store.clear_tool_approval(target, name)
    if not cleared:
        raise RegistryError(
            f"tool {name!r} is not registered in tenant {target!r}",
            status=404,
            code="tool_not_found",
        )
    store.insert_audit(
        actor=principal.actor,
        action="catalog.tool.approval_revoked",
        object_type="tool",
        object_id=name,
        detail={"tenant": target},
    )
    return {"tenant": target, "name": name, "schema_hash": None, "required_scopes": None}


@router.put("/v1/catalogs/models/{name}")
def upsert_model(
    name: str,
    body: ModelIn,
    principal: PrincipalDep,
    tenant: str | None = Query(default=None),
):
    require_role(principal, "publisher", "security")
    target = catalog_tenant(principal, tenant)
    store.upsert_model(
        target,
        name,
        body.provider,
        body.note,
        version=body.version,
        released_at=body.released_at.isoformat() if body.released_at else None,
        rolling=body.rolling,
    )
    store.insert_audit(
        actor=principal.actor,
        action="catalog.model.upsert",
        object_type="model",
        object_id=name,
        detail={
            "provider": body.provider,
            "tenant": target,
            "version": body.version,
            "rolling": body.rolling,
        },
    )
    return {
        "tenant": target,
        "name": name,
        "provider": body.provider,
        "note": body.note,
        "version": body.version,
        "released_at": body.released_at.isoformat() if body.released_at else None,
        "rolling": body.rolling,
    }


@router.put("/v1/catalogs/teams/{name}")
def upsert_team(
    name: str,
    body: TeamIn,
    principal: PrincipalDep,
    tenant: str | None = Query(default=None),
):
    require_role(principal, "publisher", "security")
    target = catalog_tenant(principal, tenant)
    store.upsert_team(target, name, body.on_call, body.allowed_scopes)
    store.insert_audit(
        actor=principal.actor,
        action="catalog.team.upsert",
        object_type="team",
        object_id=name,
        detail={"on_call": body.on_call, "scopes": body.allowed_scopes, "tenant": target},
    )
    return {
        "tenant": target,
        "name": name,
        "on_call": body.on_call,
        "allowed_scopes": body.allowed_scopes,
    }


@router.get("/v1/catalogs/tools")
def get_tools(principal: PrincipalDep, tenant: str | None = Query(default=None)):
    require_role(principal, "publisher", "security")
    return service.effective_tools(catalog_tenant(principal, tenant))


@router.get("/v1/catalogs/models")
def get_models(principal: PrincipalDep, tenant: str | None = Query(default=None)):
    require_role(principal, "publisher", "security")
    return service.effective_models(catalog_tenant(principal, tenant))


@router.get("/v1/catalogs/teams")
def get_teams(principal: PrincipalDep, tenant: str | None = Query(default=None)):
    require_role(principal, "publisher", "security")
    return service.effective_teams(catalog_tenant(principal, tenant))


@router.put("/v1/policies/{name}")
def upsert_policy(
    name: str,
    body: PolicyIn,
    principal: PrincipalDep,
    tenant: str | None = Query(default=None),
):
    require_role(principal, "security")
    target = catalog_tenant(principal, tenant)
    return service.upsert_policy(tenant=target, name=name, rules=body.rules, actor=principal.actor)


@router.get("/v1/policies")
def list_policies(principal: PrincipalDep, tenant: str | None = Query(default=None)):
    require_role(principal, "security")
    return {"policies": service.list_policies(catalog_tenant(principal, tenant))}


@router.put("/v1/webhooks/{name}")
def upsert_webhook(
    name: str,
    body: WebhookIn,
    principal: PrincipalDep,
    tenant: str | None = Query(default=None),
):
    require_role(principal, "security")
    target = catalog_tenant(principal, tenant)
    return service.upsert_webhook(
        tenant=target,
        name=name,
        url=body.url,
        secret=body.secret,
        events=body.events,
        active=body.active,
        actor=principal.actor,
    )


@router.get("/v1/webhooks")
def list_webhooks(principal: PrincipalDep, tenant: str | None = Query(default=None)):
    require_role(principal, "security")
    return {"webhooks": service.list_webhooks(catalog_tenant(principal, tenant))}


@router.get("/v1/catalogs/{kind}/{name:path}/impact")
def catalog_impact(
    kind: str,
    name: str,
    principal: PrincipalDep,
    tenant: str | None = Query(default=None),
):
    """Etki analizi: bu araç/model aktif sürümlerde nerede kullanılıyor?"""
    require_role(principal, "publisher", "security")
    if kind not in ("tools", "models", "skills", "servers"):
        raise RegistryError("unknown catalogue kind", status=404, code="unknown_catalog")
    target = catalog_tenant(principal, tenant)
    if kind == "servers":
        return service.server_impact(target, name)
    return {
        "kind": kind,
        "name": name,
        "tenant": target,
        "agents": store.agent_versions_using(kind, name, target),
    }


@router.put("/v1/catalogs/servers/{name:path}")
def upsert_mcp_server(
    name: str,
    body: McpServerIn,
    principal: PrincipalDep,
    tenant: str | None = Query(default=None),
):
    """MCP sunucusunu kaydeder: taşıma, uç ve parmak izi denetim iziyle birlikte."""
    require_role(principal, "publisher", "security")
    target = catalog_tenant(principal, tenant)
    return service.upsert_mcp_server(
        target,
        name,
        transport=body.transport,
        endpoint=body.endpoint,
        fingerprint=body.fingerprint,
        actor=principal.actor,
    )


@router.get("/v1/catalogs/servers")
def list_mcp_servers(principal: PrincipalDep, tenant: str | None = Query(default=None)):
    require_role(principal, "publisher", "security")
    return service.servers(catalog_tenant(principal, tenant))


@router.get("/v1/catalogs/servers/{name:path}")
def get_mcp_server(
    name: str,
    principal: PrincipalDep,
    tenant: str | None = Query(default=None),
):
    require_role(principal, "publisher", "security")
    return service.server_detail(catalog_tenant(principal, tenant), name)


@router.delete("/v1/catalogs/servers/{name:path}")
def revoke_mcp_server(
    name: str,
    principal: PrincipalDep,
    tenant: str | None = Query(default=None),
):
    require_role(principal, "security")
    target = catalog_tenant(principal, tenant)
    return service.revoke_mcp_server(target, name, actor=principal.actor)


@router.put("/v1/catalogs/skills/{name}")
def upsert_skill(
    name: str,
    body: SkillIn,
    principal: PrincipalDep,
    tenant: str | None = Query(default=None),
):
    """Beceriyi kaydeder: sahip, açıklama ve istediği kapsamlar denetim iziyle birlikte."""
    require_role(principal, "publisher", "security")
    return service.upsert_skill_catalog(
        catalog_tenant(principal, tenant),
        name,
        owner=body.owner,
        description=body.description,
        required_scopes=body.required_scopes,
        actor=principal.actor,
    )


@router.get("/v1/catalogs/skills")
def list_skills(principal: PrincipalDep, tenant: str | None = Query(default=None)):
    require_role(principal, "publisher", "security")
    return service.skills(catalog_tenant(principal, tenant))


@router.get("/v1/catalogs/skills/{name}")
def get_skill(name: str, principal: PrincipalDep, tenant: str | None = Query(default=None)):
    require_role(principal, "publisher", "security")
    return service.skill_detail(catalog_tenant(principal, tenant), name)


@router.delete("/v1/catalogs/skills/{name}")
def delete_skill(name: str, principal: PrincipalDep, tenant: str | None = Query(default=None)):
    require_role(principal, "security")
    return service.delete_skill_catalog(
        catalog_tenant(principal, tenant), name, actor=principal.actor
    )


@router.get("/v1/agents/{tenant}/{name}/versions/{semver}/policy")
def export_version_policy(
    tenant: str,
    name: str,
    semver: str,
    principal: PrincipalDep,
    format: str = Query(default="cedar"),
    env: str = Query(default="prod"),
    region: str | None = Query(default=None),
    target: str = Query(default="docket"),
    gateway_arn: str | None = Query(default=None),
    target_name: str = Query(default="mcp"),
    batch_limit: int = Query(default=1000, ge=1),
    package: Literal["agent", "qualified"] = Query(default="agent"),
):
    """Manifestin verdiği yetkiyi Cedar/Rego olarak verir — gateway'lerde aynı karar uygulanabilsin.

    Yanıt deterministik: `policy_hash`, metnin kendisinden türetilir ve CI'da çivilenebilir.
    Sürüm yürürlükte değilse politika her şeyi reddeder (`forbid (principal, action, resource)`),
    böylece "eski sürümün politikası hâlâ geçerli" kazası olmaz.
    """
    require_role(principal, "publisher", "security", "runtime")
    require_tenant(principal, tenant)
    result = service.export_policy(
        tenant,
        name,
        semver,
        env=env,
        fmt=format,
        region=region,
        target=target,
        gateway_arn=gateway_arn,
        target_name=target_name,
        batch_limit=batch_limit,
        qualified_package=package == "qualified",
    )
    store.insert_audit(
        actor=principal.actor,
        action="policy.export",
        object_type="agent_version",
        object_id=f"{tenant}/{name}/{semver}",
        detail={
            "format": format,
            "target": target,
            "env": env,
            "policy_hash": result["policy_hash"],
        },
    )
    return result


@router.get("/v1/policy-bundle")
def export_policy_bundle(
    principal: PrincipalDep,
    env: str = Query(default="prod"),
    tenant: str | None = Query(default=None),
    region: str | None = Query(default=None),
    format: str = Query(default="cedar"),
    batch_limit: int = Query(default=1000, ge=1),
):
    """Bir ortamda yürürlükteki bütün sürümlerin politikaları tek çağrıda.

    Rego paketleri her zaman nitelikli: aynı ajanın iki sürümü bir OPA'da çakışmaz.
    """
    require_role(principal, "publisher", "security", "runtime")
    target = list_tenant(principal, tenant)
    result = service.export_policy_bundle(
        tenant=target, env=env, region=region, fmt=format, batch_limit=batch_limit
    )
    store.insert_audit(
        actor=principal.actor,
        action="policy.export_bundle",
        object_type="environment",
        object_id=f"{target or '*'}/{env}",
        detail={
            "format": format,
            "env": env,
            "count": result["count"],
            "bundle_hash": result["bundle_hash"],
            **({"tenant": target} if target else {}),
        },
    )
    return result


@router.get("/v1/agents/{tenant}/{name}/versions/{semver}/agent-manifest")
def export_version_agent_manifest(
    tenant: str,
    name: str,
    semver: str,
    principal: PrincipalDep,
    request: Request,
    env: str = Query(default="prod"),
    region: str | None = Query(default=None),
):
    """Onaylanmış sürümü Agent Manifest v0.2 (COSE_Sign1) olarak imzalar.

    `Accept: application/cose` ile imzalı zarf, aksi hâlde base64 + çözülmüş belge döner.
    Sürüm yürürlükte değilse 409: imzalı bir belge, grant'ı öldükten sonra da "geçerli" diye okunur.
    """
    require_role(principal, "publisher", "security", "runtime")
    require_tenant(principal, tenant)
    settings = get_settings()
    result = service.export_agent_manifest(
        tenant,
        name,
        semver,
        env=env,
        region=region,
        key_path=settings.agent_manifest_key_path,
        trust_domain=settings.agent_manifest_trust_domain,
        ttl_days=settings.agent_manifest_ttl_days,
    )
    service.record_agent_manifest(
        tenant=tenant,
        agent=name,
        version=semver,
        result=result,
        actor=principal.actor,
    )
    store.insert_audit(
        actor=principal.actor,
        action="agent_manifest.export",
        object_type="agent_version",
        object_id=f"{tenant}/{name}/{semver}",
        detail={
            "manifest_id": result["manifest_id"],
            "manifest_hash": result["manifest_hash"],
            "unbound": result["unbound_artifacts"],
        },
    )
    if "application/cose" in (request.headers.get("accept") or ""):
        return Response(content=result["cose"], media_type=result["media_type"])
    return service.as_agent_manifest_json(result)
