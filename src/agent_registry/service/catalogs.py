"""Katalog okuma ve sunucu tarafı kapı değerlendirmesi."""

from .. import store
from ..config import get_settings
from ..eval_subject import carried_subject
from ..gate import gate_passed, load_catalogs, run_gate
from ..manifest import AgentManifest
from ..policy import combined_hash, evaluate
from ..signers import get_eval_signer
from .common import _artifact_mismatch, _baseline_eval


def _file_tool_scopes() -> dict[str, list[str] | None]:
    """Sürümlenmiş katalogdaki `required_scopes` — yalnız boşluğu doldurmak için."""
    entries = (load_catalogs(get_settings().catalog_dir).get("tools") or {}).get("tools", [])
    return {t["name"]: t.get("required_scopes") for t in entries if "name" in t}


def _overlay(base: list[dict], overrides: list[dict]) -> list[dict]:
    """Ad bazında birleştirme: registry kaydı aynı adlı dosya girdisini ezer, ötekiler kalır."""
    merged: dict[str, dict] = {}
    for entry in base:
        if isinstance(entry, dict) and entry.get("name"):
            merged[str(entry["name"])] = dict(entry)
    for entry in overrides:
        merged[entry["name"]] = entry
    return list(merged.values())


def load_catalog_data(tenant: str | None = None) -> dict:
    """Katalogları okur: sürümlenmiş dosyanın üzerine registry kayıtlarını ad bazında yazar.

    Registry kaydı kazanır, ama **yalnız kendi adı için**: bir aracı onaylamak takımları,
    modelleri ve diğer araçları katalogdan düşürmez. Önceden herhangi bir DB satırı varsa
    dosya bütünüyle yok sayılıyordu; ilk araç onayından sonra hiçbir sürüm terfi edemiyordu.

    Kayıt `required_scopes` yazmıyorsa sürümlenmiş dosyadaki ilan kullanılır: onayın neyi
    gerektirdiğini söylememesi, kapının o aracı "bedava" sayması demek olmamalı.
    """
    file_catalogs = load_catalogs(get_settings().catalog_dir)
    raw_tools = store.list_tools(tenant)
    file_scopes = _file_tool_scopes()
    for tool in raw_tools:
        if tool.get("required_scopes") is None and tool["name"] in file_scopes:
            tool["required_scopes"] = file_scopes[tool["name"]]
    tools = _overlay((file_catalogs.get("tools") or {}).get("tools", []), raw_tools)
    models = _overlay(
        (file_catalogs.get("models") or {}).get("models", []), store.list_models(tenant)
    )
    skills = _overlay(
        (file_catalogs.get("skills") or {}).get("skills", []), store.list_skills(tenant)
    )
    servers = _overlay(
        (file_catalogs.get("servers") or {}).get("servers", []), store.list_servers(tenant)
    )
    teams = dict((file_catalogs.get("teams") or {}).get("teams", {}))
    teams.update(store.list_teams(tenant))
    # Çağıranlar yalnız dosyada yaşar (DB tablosu yok): envanter sürümlenmiş dosyadır.
    callers = (file_catalogs.get("callers") or {}).get("callers", [])
    return {
        "callers": {"callers": callers},
        "tools": {"tools": tools},
        "servers": {"servers": servers},
        "skills": {"skills": skills},
        "models": {"models": models},
        "teams": {"teams": teams},
    }


def _db_names(rows: list[dict]) -> set[str]:
    return {row["name"] for row in rows}


def _with_source(entries: list[dict], db_names: set[str]) -> list[dict]:
    """Etkin katalog satırları: `source` hangi katmandan geldiğini söyler.

    Okuma uçları kapının gördüğü birleşimi (dosya + registry) döndürür; aksi halde
    `docket gate` bir aracı kabul ederken `/ui` "katalogda araç yok" diyordu.
    """
    rows: list[dict] = []
    for entry in entries:
        row = dict(entry)
        row["source"] = "registry" if row.get("name") in db_names else "catalog"
        rows.append(row)
    return rows


def effective_tools(tenant: str) -> dict:
    db_rows = store.list_tools(tenant)
    merged = load_catalog_data(tenant)["tools"]["tools"]
    return {"tools": _with_source(merged, _db_names(db_rows))}


def effective_models(tenant: str) -> dict:
    db_rows = store.list_models(tenant)
    merged = load_catalog_data(tenant)["models"]["models"]
    return {"models": _with_source(merged, _db_names(db_rows))}


def effective_teams(tenant: str) -> dict:
    return {"teams": load_catalog_data(tenant)["teams"]["teams"]}


def _evaluate_gate(tenant: str, manifest: AgentManifest, version: dict) -> list:
    """Terfi kararı için kapıyı sunucu tarafında yeniden koşar (istemciye güvenilmez)."""
    catalogs = load_catalog_data(tenant)
    conflicts = store.active_scopes_by_team(tenant)
    baseline = _baseline_eval(version["agent_id"], exclude_version_id=version["id"])
    settings = get_settings()

    policies = store.list_policies(tenant)
    agent = store.get_agent(tenant, manifest.agent)
    success_rate = (version.get("eval_result") or {}).get("success_rate")
    policy_problems: list[str] = []
    for policy in policies:
        policy_problems.extend(evaluate(policy["rules"], manifest, agent, success_rate))
    require_attestation = settings.eval_require_attestation or any(
        bool(policy["rules"].get("require_attestation")) for policy in policies
    )

    return run_gate(
        manifest,
        version.get("eval_result"),
        catalogs,
        conflicts,
        baseline=baseline,
        max_regression=settings.eval_max_regression,
        signer=get_eval_signer(settings),
        require_attestation=require_attestation,
        artifact_error=_artifact_mismatch(version),
        policy_problems=policy_problems,
        policy_hash=combined_hash(policies),
        policy_evaluated=bool(policies),
        require_eval_subject=any(p["rules"].get("require_eval_subject") for p in policies),
        version_hash=version["manifest_hash"],
        carried_subject_hash=carried_subject(version, version.get("eval_result")),
    )


def current_policy_hash(tenant: str) -> str | None:
    """Terfi kararına yazılacak politika kümesinin kimliği."""
    return combined_hash(store.list_policies(tenant))


def _gate_payload(checks: list) -> dict:
    return {
        "source": "registry",
        "passed": gate_passed(checks),
        "checks": [{"name": c.name, "passed": c.passed, "detail": c.detail} for c in checks],
    }


def server_impact(tenant: str, name: str) -> dict:
    """Bu sunucuyu kullanan araçlar ve o araçları ilan eden aktif sürümler.

    Federasyondan gelen bir sunucuyu iptal etmeden önce sorulacak soru: "kim ona bağlı?".
    Ad `io.github.user/name` biçiminde slash taşıdığı için yol değil, kayıt üzerinden yürünür.
    """
    tools = sorted(
        row["name"]
        for row in load_catalog_data(tenant)["tools"]["tools"]
        if row.get("server") == name
    )
    agents: list[dict] = []
    for tool in tools:
        agents.extend(store.agent_versions_using("tools", tool, tenant))
    unique = {(a["tenant"], a["agent"], a["version"]): a for a in agents}
    return {
        "kind": "servers",
        "name": name,
        "tenant": tenant,
        "tools": tools,
        "agents": list(unique.values()),
    }
