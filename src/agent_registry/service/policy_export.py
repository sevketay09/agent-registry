"""Grant'ı dışarıya politika olarak vermek: Cedar ve Rego.

Registry bir gateway değil — isteği kesen bir vekil değil, manifesti onaylayan bir kapı. Bu yüzden
docket'in verdiği grant, ajanın kendi sürecinde yaşayan imzalı bir belge; zorlaması da çağıranın
dürüstlüğüne bağlı. Bu modül o boşluğu kapatır: manifestin söylediği yetkiyi **standart bir politika
diline** çevirir, böylece aynı karar OPA/Cedar destekleyen bir gateway'de (agentgateway, ToolHive,
Envoy ext_authz) de uygulanır.

Aynı manifest iki yerde aynı cevabı vermeli diye metin deterministik: sözlük sırası sabit, zaman
damgası yok, `policy_hash` metnin kendisinden türetiliyor ve CI'da çivilenebiliyor.
"""

from __future__ import annotations

import hashlib
import re

from .. import store
from .common import RegistryError

FORMATS = ("cedar", "rego")
# Hedef gateway. "docket": jenerik Cedar (ToolHive, AVP, Envoy ext_authz). "agentcore":
# Amazon Bedrock AgentCore Policy'nin beklediği varlık/eylem adları.
TARGETS = ("docket", "agentcore")

# Dokümanın yedi kuralından bu ihracın taşıdığı beşi (1 manifestin araç listesidir; 6 acil durdurma
# registry'nin freeze mekanizmasıdır, politikaya girmez). "Onay gerekli" bir gateway'de tek yolla
# ifade edilir: `context.approval_ids` çağrılan aracı içermiyorsa izin yok. Onayı geçit alır,
# politikayı docket üretir; kimin onayladığı burada değil `decisions` defterinde durur.
#
# Kural 2 — "Seviye 2 agent yazma işlemi": banka kritiklik adları `high` ya da `level2` ise yazma
# araçları onay ister. Kritiklik adı registry'de serbest metindir; eşleme burada tek yerde durur.
WRITE_APPROVAL_CRITICALITIES = ("high", "level2")
# Kural 4 — eşik varsayılanı; istek `batch_limit` ile değiştirebilir (politika metnine yazılır).
DEFAULT_BATCH_RECORD_LIMIT = 1000

# Rego paket adları harf/rakam/altçizgi ister; ajan adı tire içerebilir.
_NON_IDENT = re.compile(r"[^a-zA-Z0-9_]")


def _ident(value: str) -> str:
    return _NON_IDENT.sub("_", value)


def _cedar_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _rego_string(value: str) -> str:
    return _cedar_string(value)


def _deny_all(
    fmt: str, reason: str, *, agent: str, version: str, prefix: str = "is not in force"
) -> str:
    """Hiçbir şeye izin vermeyen politika; sebebi yorumda (yürürlükte değil ya da kural yok)."""
    if fmt == "cedar":
        return (
            f"// docket: {agent}@{version} {prefix} — {reason}\n"
            "// This policy intentionally permits nothing.\n"
            "forbid (principal, action, resource);\n"
        )
    return (
        f"package docket.{_ident(agent)}\n\n"
        f"# {agent}@{version} {prefix} — {reason}\n"
        "default allow := false\n"
    )


def _cedar_set(values: list[str]) -> str:
    return "[" + ", ".join(f'"{_cedar_string(v)}"' for v in sorted(values)) + "]"


def _rego_set(values: list[str]) -> str:
    return "{" + ", ".join(f'"{_rego_string(v)}"' for v in sorted(values)) + "}"


def rules_plan(
    tools: list[str],
    tool_meta: list[dict],
    criticality: str | None,
    pilot_groups: list[str] | None,
    batch_limit: int,
) -> dict:
    """Yedi kuralın hangi araçlara dokunduğunu tek yerde hesaplar; Cedar ve Rego aynı planı okur.

    Bilinmeyen (`kind` yazmamış) araç yazma sayılmaz — "bilinmeyen yazma" uydurmak olurdu. Kural 5
    (sandbox) için tersi geçerli: bilinmeyen production sayılır ve sandbox'tan düşer; o eleme
    `policy_for` içinde, ihracın araç listesini kısarken yapılır.
    """
    kinds = {t["name"]: t.get("kind") for t in tool_meta}
    write = sorted(name for name in tools if kinds.get(name) == "write")
    write_or_egress = sorted(name for name in tools if kinds.get(name) in ("write", "egress"))
    level2 = criticality in WRITE_APPROVAL_CRITICALITIES
    return {
        "tainted": write_or_egress,
        "level2_write": write if level2 else [],
        "bulk": list(tools),
        "pilot_groups": sorted(pilot_groups) if pilot_groups else [],
        "batch_limit": batch_limit,
    }


def _cedar(
    agent: str,
    version: str,
    tenant: str,
    tools: list[str],
    scopes: list[str],
    env: str,
    plan: dict,
    notes: list[str],
) -> str:
    actions = ", ".join(f'Docket::Action::"{_cedar_string(tool)}"' for tool in tools) or "[]"
    scope_checks = " &&\n  ".join(
        f'context.scopes.contains("{_cedar_string(scope)}")' for scope in sorted(scopes)
    )
    conditions = [f'context.env == "{_cedar_string(env)}"', f'context.version == "{version}"']
    if scope_checks:
        conditions.append(scope_checks)
    if plan["pilot_groups"]:
        # Kural 7: pilot grubu. Bağlamda `pilot_group` yoksa koşul değerlendirilemez → izin yok.
        conditions.append(f"{_cedar_set(plan['pilot_groups'])}.contains(context.pilot_group)")

    clauses: list[str] = []
    # Kural 3: kirlenmiş çalışmada yazma/dışa gönderim onay ister. `tainted` yoksa koşul geçer.
    for name in plan["tainted"]:
        clauses.append(
            f'(action != Docket::Action::"{_cedar_string(name)}" || !(context has tainted) '
            f"|| !context.tainted || (context has approval_ids && "
            f'context.approval_ids.contains("{_cedar_string(name)}")))'
        )
    # Kural 2: Seviye 2 ajanın yazması her zaman onay ister.
    for name in plan["level2_write"]:
        clauses.append(
            f'(action != Docket::Action::"{_cedar_string(name)}" || (context has approval_ids && '
            f'context.approval_ids.contains("{_cedar_string(name)}")))'
        )
    # Kural 4: tek çağrıda eşikten fazla kayıt onay ister. `batch_records` yoksa koşul geçer.
    for name in plan["bulk"]:
        limit = int(plan["batch_limit"])
        clauses.append(
            f'(action != Docket::Action::"{_cedar_string(name)}" || !(context has batch_records) '
            f"|| context.batch_records <= {limit} || (context has approval_ids && "
            f'context.approval_ids.contains("{_cedar_string(name)}")))'
        )
    if clauses:
        conditions.append("(\n    " + "\n    && ".join(clauses) + "\n  )")
    body = " &&\n  ".join(conditions)
    comment = "".join(f"// {note}\n" for note in notes)
    return (
        f"// docket: {agent}@{version} — generated from the manifest, do not edit by hand.\n"
        "// Wire it into a Cedar-compatible gateway (ToolHive, AVP) as a policy set.\n"
        f"{comment}"
        "permit (\n"
        f'  principal == Docket::Agent::"{_cedar_string(agent)}",\n'
        f"  action in [{actions}],\n"
        f'  resource == Docket::Tenant::"{_cedar_string(tenant)}"\n'
        ") when {\n"
        f"  {body}\n"
        "};\n"
    )


def _rego(
    agent: str,
    version: str,
    tenant: str,
    tools: list[str],
    scopes: list[str],
    env: str,
    plan: dict,
    notes: list[str],
) -> str:
    tool_set = ", ".join(f'"{_rego_string(tool)}"' for tool in sorted(tools)) or None
    scope_set = ", ".join(f'"{_rego_string(scope)}"' for scope in sorted(scopes)) or None
    lines = [f"package docket.{_ident(agent)}", ""]
    lines += [f"# {note}" for note in notes]
    lines += [
        f"# {agent}@{version} — generated from the manifest, do not edit by hand.",
        "",
        "default allow := false",
        "",
        "allow if {",
        '\tinput.action.operation == "invoke_tool"',
        f'\tinput.subject.agent == "{_rego_string(agent)}"',
        f'\tinput.subject.version == "{version}"',
        f'\tinput.subject.tenant == "{_rego_string(tenant)}"',
        f'\tinput.context.env == "{_rego_string(env)}"',
    ]
    if tool_set:
        lines.append(f"\tinput.action.tool in {{{tool_set}}}")
    if scope_set:
        lines.append(f"\tevery scope in {{{scope_set}}} {{")
        lines.append("\t\tscope in input.subject.scopes")
        lines.append("\t}")
    if plan["pilot_groups"]:
        lines.append(f"\tinput.context.pilot_group in {_rego_set(plan['pilot_groups'])}")

    helpers: list[str] = []
    if plan["tainted"]:
        lines.append("\tnot tainted_without_approval")
        helpers.append(
            "tainted_without_approval if {\n"
            "\tinput.context.tainted == true\n"
            f"\tinput.action.tool in {_rego_set(plan['tainted'])}\n"
            "\tnot approval_for_tool\n}\n"
        )
    if plan["level2_write"]:
        lines.append("\tnot level2_write_without_approval")
        helpers.append(
            "level2_write_without_approval if {\n"
            f"\tinput.action.tool in {_rego_set(plan['level2_write'])}\n"
            "\tnot approval_for_tool\n}\n"
        )
    if plan["bulk"]:
        lines.append("\tnot bulk_without_approval")
        helpers.append(
            "bulk_without_approval if {\n"
            f"\tinput.context.batch_records > {int(plan['batch_limit'])}\n"
            "\tnot approval_for_tool\n}\n"
        )
    if helpers:
        helpers.append(
            "approval_for_tool if {\n"
            "\tsome approved in input.context.approval_ids\n"
            "\tapproved == input.action.tool\n}\n"
        )
    lines.append("}")
    text = "\n".join(lines) + "\n"
    if helpers:
        text += "\n" + "\n".join(helpers)
    return text


def _cedar_agentcore(
    agent: str, version: str, tools: list[str], gateway_arn: str, target_name: str
) -> str:
    """AgentCore Policy biçimi: eylem `<Target>___<tool>`, kaynak gateway ARN'i.

    Kimlik burada yazılmıyor: AgentCore gateway'i çağıranı JWT yetkilendiricisiyle doğrular,
    politika da yalnızca "hangi araç" sorusunu cevaplar. Bu yüzden `principal` serbest bırakılıyor
    ve kapsam koşulu konmuyor — kapsam terfi anında kapıda doğrulanmış bir olgudur, burada yeniden
    uydurulmaz.
    """
    actions = (
        ", ".join(
            f'AgentCore::Action::"{_cedar_string(target_name)}___{_cedar_string(tool)}"'
            for tool in sorted(tools)
        )
        or "[]"
    )
    return (
        f"// docket: {agent}@{version} — AgentCore Policy export, do not edit by hand.\n"
        "// Attach to a gateway policy engine with mode ENFORCE.\n"
        f"// Tools: {', '.join(sorted(tools)) or '(none)'}\n"
        "permit (\n"
        "  principal,\n"
        f"  action in [{actions}],\n"
        f'  resource == AgentCore::Gateway::"{_cedar_string(gateway_arn)}"\n'
        ");\n"
    )


def _tool_metadata(tenant: str, tools: list[str]) -> dict[str, dict]:
    """İhraç edilen araçların katalog üst verisi (kind, data_class, production).

    Katalog birleşimi `load_catalog_data` ile okunur: sürümlenmiş dosya + registry kayıtları.
    Katalogda olmayan araç "bilinmiyor" olarak gelir; hiçbir kural onu yazma saymaz.
    """
    from .catalogs import load_catalog_data

    catalogs = load_catalog_data(tenant)
    entries = {t["name"]: t for t in (catalogs.get("tools") or {}).get("tools", []) if "name" in t}
    out: dict[str, dict] = {}
    for name in tools:
        entry = entries.get(name) or {}
        out[name] = {
            "name": name,
            "kind": entry.get("kind"),
            "data_class": entry.get("data_class"),
            "production": entry.get("production"),
        }
    return out


def policy_for(
    tenant: str,
    agent: str,
    version: str,
    *,
    env: str,
    fmt: str = "cedar",
    region: str | None = None,
    target: str = "docket",
    gateway_arn: str | None = None,
    target_name: str = "mcp",
    batch_limit: int = DEFAULT_BATCH_RECORD_LIMIT,
) -> dict:
    if target not in TARGETS:
        raise RegistryError(
            f"unknown policy target {target!r}; expected one of {', '.join(TARGETS)}",
            status=422,
            code="unknown_policy_target",
        )
    if target == "agentcore" and fmt != "cedar":
        raise RegistryError(
            "AgentCore Policy speaks Cedar; ask for format=cedar",
            status=422,
            code="unsupported_policy_target",
        )
    if target == "agentcore" and not gateway_arn:
        raise RegistryError(
            "target=agentcore needs gateway_arn: the policy is scoped to one gateway",
            status=422,
            code="gateway_arn_required",
        )
    if fmt not in FORMATS:
        raise RegistryError(
            f"unknown policy format {fmt!r}; expected one of {', '.join(FORMATS)}",
            status=422,
            code="unknown_policy_format",
        )
    if batch_limit < 1:
        raise RegistryError(
            "batch_limit must be a positive integer", status=422, code="invalid_batch_limit"
        )
    record = store.get_agent(tenant, agent)
    if record is None:
        raise RegistryError(f"agent {agent!r} is not registered", status=404, code="unknown_agent")
    row = store.get_version(record["id"], version)
    if row is None:
        raise RegistryError(
            f"version {version!r} of {agent} is not registered",
            status=404,
            code="unknown_version",
        )

    deployment = store.get_active_deployment(record["id"], env, region)
    # prod dışındaki yayın ve canary sürümü `candidate` bırakır; resolve ona izin (grant) verir.
    # O yüzden durum değil, bu sürümün kendi deployment'ı da yeterlidir.
    in_force = (row["state"] == "active" and deployment is not None) or store.is_live(
        row["id"], env, region
    )
    manifest = row["manifest_json"] or {}

    if not in_force:
        reason = (
            f"version state is {row['state']!r}"
            if row["state"] != "active"
            else f"no active deployment in {env}"
        )
        text = _deny_all(fmt, reason, agent=agent, version=version)
    else:
        tenant_scope = manifest.get("tenant") or tenant
        tools = sorted(manifest.get("tools") or [])
        scopes = sorted(manifest.get("data_scopes") or [])
        notes: list[str] = []
        if env == "sandbox":
            # Kural 5 — sandbox'tan production aracına çıkış yok. `production: false` demeyen
            # (bilinmeyen dâhil) her araç production sayılır ve listeden düşer.
            meta = _tool_metadata(tenant, tools)
            tools = [name for name in tools if meta[name].get("production") is False]
            blocked = sorted(set(manifest.get("tools") or []) - set(tools))
            if blocked:
                notes.append(f"rule 5 (sandbox): production/unknown tools blocked: {blocked}")
            if not tools:
                text = _deny_all(
                    fmt,
                    "no declared tool is production:false, and sandbox permits nothing else",
                    agent=agent,
                    version=version,
                    prefix="permits nothing in sandbox",
                )
                return _policy_response(
                    fmt, target, agent, version, tenant, env, True, row["manifest_hash"], text
                )
        if target == "agentcore":
            assert gateway_arn is not None  # yukarıda doğrulandı
            text = _cedar_agentcore(agent, version, tools, gateway_arn, target_name)
        else:
            meta = _tool_metadata(tenant, tools)
            plan = rules_plan(
                tools,
                list(meta.values()),
                (record or {}).get("criticality"),
                manifest.get("pilot_groups"),
                batch_limit,
            )
            builder = _cedar if fmt == "cedar" else _rego
            text = builder(agent, version, tenant_scope, tools, scopes, env, plan, notes)

    return _policy_response(
        fmt, target, agent, version, tenant, env, in_force, row["manifest_hash"], text
    )


def _policy_response(
    fmt: str,
    target: str,
    agent: str,
    version: str,
    tenant: str,
    env: str,
    in_force: bool,
    manifest_hash: str | None,
    text: str,
) -> dict:
    return {
        "format": fmt,
        "target": target,
        "agent": agent,
        "version": version,
        "tenant": tenant,
        "env": env,
        "in_force": in_force,
        "manifest_hash": manifest_hash,
        "policy": text,
        "policy_hash": "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest(),
    }
