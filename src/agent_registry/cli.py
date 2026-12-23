"""Komut satırı: sunucu, şema kurulumu, CI kapısı."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from datetime import datetime
from pathlib import Path

from . import service, store
from .archive import ArchiveError, deliver_worm, deliver_worm_s3, verify_archive, write_manifest
from .artifacts import FileSystemStore
from .config import get_settings
from .db import close_pool, init_schema
from .doctor import run_doctor
from .gate import gate_passed, load_catalogs, run_gate
from .manifest import AgentManifest
from .policy import combined_hash, evaluate, policy_hash, validate_rules
from .service import RegistryError
from .signers import SignerError, get_eval_signer
from .webhooks import deliver_once


def _load_json_or_yaml(path: str) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    if path.endswith((".yaml", ".yml")):
        import yaml

        return yaml.safe_load(text)
    return json.loads(text)


def cmd_init_db(_args) -> int:
    init_schema()
    print("schema applied")
    return 0


def cmd_serve(args) -> int:
    settings = get_settings()
    if not settings.api_keys and not settings.oidc_enabled:
        print(
            "error: neither REGISTRY_API_KEYS nor OIDC is configured; "
            "the server refuses to start without authentication",
            file=sys.stderr,
        )
        return 2
    if settings.signing_backend == "hmac" and not settings.registry_signing_key:
        print(
            "error: REGISTRY_SIGNING_KEY is not set; "
            "the server refuses to sign manifests with an empty key",
            file=sys.stderr,
        )
        return 2

    import logging

    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    uvicorn.run("agent_registry.api:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def _policy_sets(path: str) -> list[dict]:
    """Politika dosyasını okur: export şekli, tek politika ya da çıplak kural nesnesi."""
    raw = _load_json_or_yaml(path)
    entries: list[dict]
    if isinstance(raw, dict) and "policies" in raw:
        entries = list(raw["policies"] or [])
    elif isinstance(raw, dict) and "rules" in raw:
        entries = [raw]
    elif isinstance(raw, dict):
        entries = [{"name": "inline", "rules": raw}]
    else:
        print(f"error: {path}: expected an object with rules", file=sys.stderr)
        raise SystemExit(2)
    out: list[dict] = []
    for index, entry in enumerate(entries):
        rules: dict = entry.get("rules") if isinstance(entry, dict) else None  # type: ignore[assignment]
        problems = validate_rules(rules)
        if problems:
            name = entry.get("name", f"#{index}") if isinstance(entry, dict) else f"#{index}"
            print(f"error: {path}: policy {name}: {'; '.join(problems)}", file=sys.stderr)
            raise SystemExit(2)
        out.append(
            {
                "tenant": entry.get("tenant") or "*",
                "name": entry.get("name") or f"policy-{index}",
                "version": int(entry.get("version") or 0),
                "hash": policy_hash(rules),
                "rules": rules,
            }
        )
    return out


def _policy_problems(policies: list[dict], manifest: dict, eval_result: dict | None) -> list[str]:
    """Sunucudaki değerlendirmenin aynısı — CI ile terfi kararı ayrışmasın."""
    try:
        parsed = AgentManifest.model_validate(manifest)
    except Exception:  # noqa: BLE001 — şema zaten manifest_schema kontrolünde raporlanır
        return []
    success_rate = (eval_result or {}).get("success_rate")
    agent = {
        "criticality": manifest.get("criticality"),
        "owner_team": manifest.get("owner"),
    }
    problems: list[str] = []
    for policy in policies:
        problems.extend(evaluate(policy["rules"], parsed, agent, success_rate))
    return problems


def cmd_policy_export(args) -> int:
    """Aktif politikaları dosyaya yazar: CI aynı kuralları görsün diye."""
    policies = store.list_policies(args.tenant)
    payload = {
        "policies": [
            {key: row[key] for key in ("tenant", "name", "version", "hash", "rules")}
            for row in policies
        ]
    }
    text = json.dumps(payload, ensure_ascii=False, indent=2, default=str)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print(f"exported {len(policies)} policy(ies) to {args.out}")
    else:
        print(text)
    return 0


def cmd_gate(args) -> int:
    manifest = _load_json_or_yaml(args.manifest)
    eval_result = _load_json_or_yaml(args.eval_result) if args.eval_result else None
    catalogs = load_catalogs(args.catalog_dir)

    conflicts = []
    conflict_error = None
    if args.no_db:
        # Açık tercih, ama sonuç yine fail-closed: koşmayan kontrol geçti sayılmaz.
        conflict_error = "check skipped (--no-db)"
    else:
        tenant = (manifest or {}).get("tenant")
        if tenant:
            try:
                conflicts = store.active_scopes_by_team(tenant)
            except Exception as exc:  # DB yoksa kapı fail-closed kalır
                conflict_error = str(exc)
                print(
                    f"error: registry unreachable, scope-conflict check failed ({exc})",
                    file=sys.stderr,
                )

    require_attestation = args.require_attestation or get_settings().eval_require_attestation
    try:
        # İmzalı bir eval, zorunluluk açık olmasa da doğrulanabilmeli. Anahtar
        # tanımlı değilse imza doğrulanamaz; run_gate bunu eval_evidence
        # kontrolünde fail-closed olarak raporlar.
        signer = get_eval_signer(get_settings())
    except SignerError:
        signer = None

    policies = _policy_sets(args.policy) if args.policy else []
    policy_problems = _policy_problems(policies, manifest or {}, eval_result) if policies else []
    if policies:
        print(f"policy: {len(policies)} set(s) from {args.policy}", file=sys.stderr)

    checks = run_gate(
        manifest,
        eval_result,
        catalogs,
        conflicts,
        signer=signer,
        require_attestation=require_attestation,
        conflict_error=conflict_error,
        policy_problems=policy_problems,
        policy_hash=combined_hash(policies),
        policy_evaluated=bool(policies),
    )
    ok = gate_passed(checks)

    if args.json:
        print(
            json.dumps(
                {"passed": ok, "checks": [c.__dict__ for c in checks]}, ensure_ascii=False, indent=2
            )
        )
    else:
        for c in checks:
            mark = "PASS" if c.passed else "FAIL"
            print(f"[{mark}] {c.name:16} {c.detail}")
        print("\nRESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def cmd_gc_artifacts(args) -> int:
    """Hiçbir sürümün işaret etmediği eval artefaktlarını temizler."""
    referenced = store.referenced_artifacts()
    artifacts = FileSystemStore(get_settings().artifact_dir)
    orphans = sorted(key for key in artifacts.iter_keys() if key not in referenced)
    if not args.dry_run:
        for key in orphans:
            artifacts.delete(key)
    verb = "would delete" if args.dry_run else "deleted"
    print(f"{verb} {len(orphans)} artifact(s)")
    return 0


def cmd_keys_generate(args) -> int:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    directory = Path(args.dir)
    directory.mkdir(parents=True, exist_ok=True)
    private_path = directory / f"{args.kid}.key"
    public_path = directory / f"{args.kid}.pub"
    if private_path.exists() and not getattr(args, "force", False):
        print(f"error: {private_path} already exists; choose a new kid", file=sys.stderr)
        return 2

    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_path.write_bytes(private_pem)
    os.chmod(private_path, 0o600)
    public_path.write_bytes(public_pem)
    os.chmod(public_path, 0o644)
    print(f"generated {args.kid}: {private_path} (private), {public_path} (public)")
    return 0


def cmd_keys_rotate(args) -> int:
    private_path = Path(args.dir) / f"{args.kid}.key"
    if private_path.exists():
        print("error: the kid already exists; rotation needs a new kid", file=sys.stderr)
        return 2
    return cmd_keys_generate(args)


def cmd_keys_list(args) -> int:
    from cryptography.hazmat.primitives import serialization

    directory = Path(args.dir)
    found = False
    for path in sorted(directory.glob("*.pub")):
        try:
            key = serialization.load_pem_public_key(path.read_bytes())
            raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        except Exception as exc:  # noqa: BLE001 - bozuk dosya atlanır
            print(f"{path.stem} invalid ({exc})")
            continue
        fingerprint = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
        print(f"{path.stem} {fingerprint}")
        found = True
    if not found:
        print(f"no public keys in {directory}")
    return 0


def cmd_report(args) -> int:
    print(
        json.dumps(
            store.report_snapshot(args.tenant),
            indent=2,
            ensure_ascii=False,
            default=str,
        )
    )
    return 0


def cmd_keygen(args) -> int:
    """Agent Manifest imzası için Ed25519 anahtarı üretir (dosya 0600)."""
    from .service.agent_manifest import generate_key

    try:
        result = generate_key(Path(args.out))
    except RegistryError as exc:
        print(f"[FAIL] {exc.code}: {exc}", file=sys.stderr)
        return 1
    print(f"private key: {result['path']} (0600, keep it out of git)")
    print(f"public key:  {result['public_key']}")
    print(f"key id:      {result['key_id']}")
    print("point AGENT_MANIFEST_KEY at the private file")
    return 0


def cmd_export_manifest(args) -> int:
    """Onaylanmış sürümü Agent Manifest v0.2 (COSE_Sign1) olarak imzalar."""
    settings = get_settings()
    try:
        result = service.export_agent_manifest(
            args.tenant,
            args.agent,
            args.version,
            env=args.env,
            region=args.region,
            key_path=args.key or settings.agent_manifest_key_path,
            trust_domain=settings.agent_manifest_trust_domain,
            ttl_days=settings.agent_manifest_ttl_days,
        )
    except RegistryError as exc:
        print(f"[FAIL] {exc.code}: {exc}", file=sys.stderr)
        return 1
    service.record_agent_manifest(
        tenant=args.tenant,
        agent=args.agent,
        version=args.version,
        result=result,
        actor=args.actor,
    )
    if args.out:
        Path(args.out).write_bytes(result["cose"])
        print(f"wrote {args.out} ({len(result['cose'])} bytes, {result['media_type']})")
    if args.json:
        print(json.dumps(service.as_agent_manifest_json(result), indent=2, default=str))
    elif not args.out:
        print(result["cose_b64"])
    print(
        f"manifest {result['manifest_id']} {result['manifest_hash']} "
        f"profile={result['profile']} unbound={len(result['unbound_artifacts'])}",
        file=sys.stderr,
    )
    return 0


def cmd_verify_manifest(args) -> int:
    """İhraç edilen COSE dosyasını verilen açık anahtarla doğrular."""
    try:
        result = service.verify_agent_manifest(Path(args.file).read_bytes(), args.public_key)
    except RegistryError as exc:
        print(f"[FAIL] {exc.code}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result["verified"] else 1


def cmd_import_mcp(args) -> int:
    """Dış katalogdan sunucu içe alır; hiçbir satırı onaylamaz."""
    from .service import import_mcp as importer

    origin_url = args.from_registry.rstrip("/") if args.from_registry else None
    if origin_url:
        servers = importer.fetch_registry(origin_url, limit=args.limit)
        source = "mcp-registry"
    else:
        servers = importer.read_file(args.from_file)
        source = "file"

    report = importer.import_servers(
        servers,
        tenant=args.tenant,
        source=source,
        source_url=origin_url or args.from_file,
        actor=args.actor,
        dry_run=args.dry_run,
    )
    if args.json:
        print(json.dumps(report.as_dict(), indent=2, ensure_ascii=False))
    else:
        verb = "would import" if args.dry_run else "imported"
        print(
            f"{verb} {len(report.inserted)} new, {len(report.updated)} updated, "
            f"{len(report.unchanged)} unchanged, {len(report.skipped)} skipped"
        )
        for entry in report.skipped:
            print(f"  skipped {entry.get('name') or '?'}: {entry['reason']}")
        if report.approved_untouched:
            print(
                "  still approved with a new fingerprint (a human should re-review): "
                + ", ".join(sorted(report.approved_untouched))
            )
        if not args.dry_run and (report.inserted or report.updated):
            print(
                "every imported server is pending: approve with "
                "PUT /v1/catalogs/servers/{name} before its tools can promote"
            )
    return 0


def cmd_expire_approvals(_args) -> int:
    expired = store.expire_pending_promotions()
    print(f"expired {len(expired)} pending promotion(s)")
    return 0


def cmd_archive_audit(args) -> int:
    """Audit olaylarını JSONL'e aktarır; append-only kayıtları silmez."""
    try:
        before = datetime.fromisoformat(args.before)
    except ValueError:
        print("error: --before must be an ISO-8601 timestamp", file=sys.stderr)
        return 2
    if before.tzinfo is None:
        print("error: --before must include a timezone", file=sys.stderr)
        return 2

    rows = store.audit_events_before(before, args.limit)
    lines = [json.dumps(row, ensure_ascii=False, default=str) for row in rows]
    Path(args.out).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    # Manifest: dosyanın özeti + o andaki imzalı kök (silinen yok, yalnız kanıt).
    root = service.transparency_root()
    seal = service.archive_seal(rows, root["tree_size"])
    manifest = write_manifest(
        args.out,
        before=before.isoformat(),
        row_count=len(rows),
        last_audit_id=rows[-1]["id"] if rows else None,
        root=root,
        seal=seal,
    )
    if seal["unsealed_ids"]:
        print(
            f"warning: {len(seal['unsealed_ids'])} event(s) are not in the transparency tree: "
            f"{seal['unsealed_ids'][:10]}",
            file=sys.stderr,
        )
    print(f"archived {len(rows)} event(s) to {args.out}")
    print(f"manifest {manifest}")
    return 0


def cmd_verify_archive(args) -> int:
    """Arşiv dosyasını manifestine karşı doğrular; bozulmuşsa 2 ile çıkar."""
    try:
        summary = verify_archive(args.path)
    except ArchiveError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
    else:
        print(
            f"archive ok: {summary['line_count']} event(s), "
            f"last audit id {summary['last_audit_id']}, "
            f"root tree_size {summary['tree_size']}"
        )
        if not summary["content_verified"]:
            why = (
                f"{summary['unsealed_rows']} row(s) are not in the tree"
                if summary["unsealed_rows"]
                else "the archive predates per-row sealing"
            )
            print(f"warning: row content is not verified against the signed root ({why})")
    return 0


def cmd_deliver_archive(args) -> int:
    try:
        receipts = []
        if args.worm_dir:
            receipts.append(deliver_worm(args.archive, args.worm_dir))
        if args.s3 or (not args.worm_dir and os.environ.get("WORM_S3_BUCKET")):
            receipts.append(deliver_worm_s3(args.archive))
    except ArchiveError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not receipts:
        print("error: --worm-dir or --s3 (or WORM_S3_BUCKET) is required", file=sys.stderr)
        return 2
    if args.json:
        print(
            json.dumps(
                receipts[0] if len(receipts) == 1 else receipts, ensure_ascii=False, sort_keys=True
            )
        )
    else:
        for receipt in receipts:
            target = receipt.get("delivery_dir") or receipt.get("bucket")
            retention = receipt["retention"] if "retention" in receipt else receipt.get("mode")
            print(f"delivered {receipt['file']} -> {target} (receipt {retention})")
    return 0


def cmd_deliver_webhooks(args) -> int:
    result = deliver_once(limit=args.limit)
    print(f"delivered={result['delivered']} failed={result['failed']}")
    return 0


def cmd_agents(args) -> int:
    rows = store.list_agents(tenant=args.tenant, owner=args.owner)
    for r in rows:
        ver = r.get("active_version") or "-"
        print(f"{r['tenant']:12} {r['name']:24} {r['owner_team']:20} {ver}")
    return 0


def cmd_agent(args) -> int:
    """Tek ajanın bugünkü hâli: aktif sürüm, kapsamlar, dağıtım, dondurma."""
    tenant, _, name = args.ref.partition("/")
    if not tenant or not name:
        print("error: give <tenant>/<name>, e.g. acme/claim-triage", file=sys.stderr)
        return 2
    try:
        detail = service.agent_detail(tenant=tenant, name=name)
        versions = service.agent_versions(tenant=tenant, name=name)
    except RegistryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        detail["versions"] = versions["versions"]
        print(json.dumps(detail, indent=2, ensure_ascii=False, default=str))
        return 0

    agent = detail["agent"]
    active = detail["active"]
    freeze = detail["freeze"]
    state = "retired" if agent["retired_at"] else ("frozen" if freeze["frozen"] else "running")
    print(f"{tenant}/{agent['name']}  {state}")
    print(f"  owner      {agent['owner_team'] or '-'}")
    if agent["purpose"]:
        print(f"  purpose    {agent['purpose']}")
    if active["semver"]:
        since = active["since"].isoformat()[:16].replace("T", " ") if active["since"] else "-"
        digest = (active["manifest_hash"] or "")[:20]
        print(f"  active     {active['semver']}  {digest}…  since {since}")
        rate = active["success_rate"]
        print(f"  eval       {f'{rate:.3f}' if rate is not None else 'no evidence'}")
        print(f"  model      {active['model'] or '-'}   criticality {active['criticality'] or '-'}")
        print(f"  scopes     {', '.join(map(str, active['data_scopes'])) or '-'}")
        tool_names = [t if isinstance(t, str) else str(t.get("name", "?")) for t in active["tools"]]
        print(f"  tools      {', '.join(tool_names) or '-'}")
    else:
        print("  active     no promoted version")
    counts = detail["counts"]
    print(
        f"  versions   {counts['versions']} ({counts['active_versions']} active, "
        f"{counts['retired_versions']} retired)   deployments {counts['deployments']} active"
    )
    if freeze["frozen"]:
        print(f"  frozen     {freeze['scope']} scope since {freeze['since']}: {freeze['reason']}")
    for row in versions["versions"][:5]:
        commit = (row["git_commit"] or "-")[:8]
        stamp = row["created_at"].isoformat()[:16].replace("T", " ") if row["created_at"] else "-"
        print(f"    {row['semver']:12} {row['state']:12} {commit}  {stamp}")
    return 0


def cmd_explain(args) -> int:
    """Bir reddin nedenini gösterir: kod, aktör, yol, ayrıntı."""
    row: dict | None
    if args.last:
        rows = store.recent_decisions(limit=1)
        if not rows:
            print("no decisions recorded yet", file=sys.stderr)
            return 1
        row = rows[0]
    else:
        if not args.decision_id:
            print("error: give a decision id or --last", file=sys.stderr)
            return 2
        row = store.get_decision(args.decision_id)
        if row is None:
            print(f"decision not found: {args.decision_id}", file=sys.stderr)
            return 1

    print(f"{row['ts'].isoformat()}  {row['status']}  {row['code']}")
    print(f"  actor   {row['actor']}")
    print(f"  tenant  {row['tenant'] or '-'}")
    print(f"  request {row['method']} {row['path']}  (request_id {row['request_id'] or '-'})")
    print(f"  message {row['message']}")
    if row["detail"]:
        print("  detail")
        print(json.dumps(row["detail"], indent=4, ensure_ascii=False, default=str))
    return 0


def cmd_decisions_prune(args) -> int:
    if args.keep_days < 1 and not args.yes:
        print("error: refusing to keep fewer than one day without --yes", file=sys.stderr)
        return 2
    removed = store.prune_decisions(keep_days=args.keep_days)
    print(f"pruned {removed} decision(s) older than {args.keep_days} day(s)")
    return 0


def cmd_freeze(args) -> int:
    if not args.agent:
        if not args.tenant:
            print("error: give <tenant>/<name> or --tenant", file=sys.stderr)
            return 2
        try:
            result = service.freeze_tenant(tenant=args.tenant, reason=args.reason, actor="cli")
        except RegistryError as exc:
            print(f"refused: {exc.code}: {exc.message}", file=sys.stderr)
            return 1
        print(
            f"frozen tenant {args.tenant} · cursor {result['cursor']} · "
            "every agent in it now resolves to 423"
        )
        return 0
    tenant, _, name = args.agent.partition("/")
    if not name:
        print("error: use <tenant>/<name>", file=sys.stderr)
        return 2
    try:
        result = service.freeze(tenant=tenant, name=name, reason=args.reason, actor="cli")
    except RegistryError as exc:
        print(f"refused: {exc.code}: {exc.message}", file=sys.stderr)
        return 1
    print(f"frozen {tenant}/{name} · cursor {result['cursor']} · resolve now returns 423")
    return 0


def cmd_unfreeze(args) -> int:
    if not args.agent:
        if not args.tenant:
            print("error: give <tenant>/<name> or --tenant", file=sys.stderr)
            return 2
        try:
            result = service.unfreeze_tenant(tenant=args.tenant, actor="cli")
        except RegistryError as exc:
            print(f"refused: {exc.code}: {exc.message}", file=sys.stderr)
            return 1
        print(f"unfrozen tenant {args.tenant} · cursor {result['cursor']}")
        return 0
    tenant, _, name = args.agent.partition("/")
    if not name:
        print("error: use <tenant>/<name>", file=sys.stderr)
        return 2
    if args.request:
        try:
            result = service.request_unfreeze(
                tenant=tenant, name=name, actor="cli:owner", reason=args.reason
            )
        except RegistryError as exc:
            print(f"refused: {exc.code}: {exc.message}", file=sys.stderr)
            return 1
        print(f"unfreeze requested for {tenant}/{name} · request {result['request_id']}")
        print(
            f"a security approver confirms: docket unfreeze {args.agent} "
            f"--request-id {result['request_id']}"
        )
        return 0
    if not args.request_id:
        print(
            "error: unfreezing needs two people — request it with --request, then approve "
            "with --request-id",
            file=sys.stderr,
        )
        return 2
    try:
        result = service.unfreeze(
            tenant=tenant, name=name, actor="cli:security", request_id=args.request_id
        )
    except RegistryError as exc:
        print(f"refused: {exc.code}: {exc.message}", file=sys.stderr)
        return 1
    print(
        f"unfrozen {tenant}/{name} · cursor {result['cursor']} · "
        f"requested by {result['requested_by']}"
    )
    return 0


def cmd_frozen(args) -> int:
    result = service.frozen_agents(tenant=args.tenant)
    if not result["count"]:
        print("no frozen agents")
        return 0
    print(f"{'tenant':12} {'agent':24} {'since':32} reason")
    for row in result["frozen"]:
        # ad '*' ise dondurma kiracı geneli: tek satır, bütün ajanlar.
        print(f"{row['tenant']:12} {row['name']:24} {row['ts'].isoformat()}  {row['reason']}")
    return 0


def cmd_revocations(args) -> int:
    result = service.revocations(since=args.since, limit=args.limit)
    for row in result["changes"]:
        state = "frozen" if row["frozen"] else "unfrozen"
        print(f"{row['id']:6} {row['ts'].isoformat()}  {state:9} {row['tenant']}/{row['name']}")
    print(f"cursor {result['cursor']}")
    return 0


def cmd_doctor(_args) -> int:
    """Kurulumu çalıştırmadan önce denetler; bir ✗ varsa çıkış kodu 1."""
    findings = run_doctor()
    for finding in findings:
        print(f"[{'✓' if finding.ok else '✗'}] {finding.name:20} {finding.detail}")
    failed = [finding for finding in findings if not finding.ok]
    print("\nRESULT:", "OK" if not failed else f"{len(failed)} problem(s)")
    return 0 if not failed else 1


def cmd_cost(args) -> int:
    """Harcama raporu: koşu kayıtlarındaki maliyetten, ajan ve model kırılımıyla."""
    result = service.spend(tenant=args.tenant, since=args.since, until=args.until)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return 0
    print(
        f"{result['tenant']}: ${result['total_usd']:.6f} over {result['runs']} run(s)"
        f" · window {result['since'] or '—'} → {result['until'] or '—'}"
    )
    if result["unpriced_runs"]:
        print(f"  {result['unpriced_runs']} run(s) reported no cost")
    for row in result["by_agent"]:
        print(
            f"  {row['agent']:24} {row['model'] or 'unknown':20} "
            f"{row['runs']:5} run  ${row['cost_usd']:.6f}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="docket", description="docket — the registry for agents")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("serve", help="start the API server")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8100)
    s.add_argument("--reload", action="store_true")
    s.set_defaults(func=cmd_serve)

    s = sub.add_parser("init-db", help="apply the schema")
    s.set_defaults(func=cmd_init_db)

    s = sub.add_parser("gate", help="CI gate: run the thirteen checks on a manifest")
    s.add_argument("--manifest", required=True)
    s.add_argument("--eval-result")
    s.add_argument("--catalog-dir", default="./catalogs")
    s.add_argument(
        "--policy",
        help="policy file (docket policy export output, a single policy or a bare rules object)",
    )
    s.add_argument("--json", action="store_true")
    s.add_argument(
        "--no-db",
        action="store_true",
        help="skip the scope-conflict check (the gate still fails: unverified)",
    )
    s.add_argument(
        "--require-attestation",
        action="store_true",
        help="reject eval results that are not signed",
    )
    s.set_defaults(func=cmd_gate)

    s = sub.add_parser("keys", help="manage Ed25519 grant signing keys")
    keys_sub = s.add_subparsers(dest="keys_command", required=True)

    generate = keys_sub.add_parser("generate", help="generate a new key pair")
    generate.add_argument("--kid", required=True)
    generate.add_argument("--dir", default="./keys")
    generate.add_argument("--force", action="store_true")
    generate.set_defaults(func=cmd_keys_generate)

    rotate = keys_sub.add_parser("rotate", help="generate a new kid for rotation")
    rotate.add_argument("--kid", required=True)
    rotate.add_argument("--dir", default="./keys")
    rotate.set_defaults(func=cmd_keys_rotate)

    list_keys = keys_sub.add_parser("list", help="list public keys and fingerprints")
    list_keys.add_argument("--dir", default="./keys")
    list_keys.set_defaults(func=cmd_keys_list)

    s = sub.add_parser("report", help="operational report as JSON")
    s.add_argument("--tenant")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("expire-approvals", help="reject expired pending promotions")
    s.set_defaults(func=cmd_expire_approvals)

    s = sub.add_parser(
        "archive-audit",
        help="export audit events to JSONL plus a signed manifest (no deletion)",
    )
    s.add_argument("--before", required=True, help="ISO-8601 timestamp with timezone")
    s.add_argument("--out", required=True, help="output .jsonl path")
    s.add_argument("--limit", type=int, default=10_000)
    s.set_defaults(func=cmd_archive_audit)

    s = sub.add_parser("verify-archive", help="verify an audit archive against its signed manifest")
    s.add_argument("path", help="the .jsonl file written by archive-audit")
    s.add_argument("--json", action="store_true", help="print the summary as JSON")
    s.set_defaults(func=cmd_verify_archive)

    s = sub.add_parser(
        "deliver-archive",
        help="verify an archive and deliver a read-only WORM bundle and/or S3 Object Lock",
    )
    s.add_argument("archive", help="the .jsonl file written by archive-audit")
    s.add_argument("--worm-dir", default="", help="local write-once target directory")
    s.add_argument("--s3", action="store_true", help="also deliver to WORM_S3_* Object Lock bucket")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_deliver_archive)

    s = sub.add_parser("deliver-webhooks", help="deliver pending webhook outbox rows")
    s.add_argument("--limit", type=int, default=50)
    s.set_defaults(func=cmd_deliver_webhooks)

    s = sub.add_parser("gc-artifacts", help="delete eval artifacts no version references")
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(func=cmd_gc_artifacts)

    s = sub.add_parser("policy", help="export the active policy set for CI")
    policy_sub = s.add_subparsers(dest="policy_command", required=True)
    export = policy_sub.add_parser("export", help="write the active policies as a file")
    export.add_argument("--tenant")
    export.add_argument("--out", "-o")
    export.set_defaults(func=cmd_policy_export)

    s = sub.add_parser("import-mcp", help="import MCP servers from a registry or a file")
    source = s.add_mutually_exclusive_group(required=True)
    source.add_argument("--from-registry", help="base URL of an MCP Registry API, e.g. http://host")
    source.add_argument("--from-file", help='a server.json, an array, or {"servers": [...]}')
    s.add_argument("--tenant", default="*")
    s.add_argument("--actor", default="cli")
    s.add_argument("--limit", type=int, default=200)
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_import_mcp)

    s = sub.add_parser("keygen", help="generate the Ed25519 key used to sign agent manifests")
    s.add_argument("--out", default=str(Path.home() / ".docket" / "agent-manifest.key"))
    s.set_defaults(func=cmd_keygen)

    s = sub.add_parser("export-manifest", help="sign an in-force version as an Agent Manifest v0.2")
    s.add_argument("--tenant", required=True)
    s.add_argument("--agent", required=True)
    s.add_argument("--version", required=True)
    s.add_argument("--env", default="prod")
    s.add_argument("--region")
    s.add_argument("--key", help="Ed25519 seed file (defaults to AGENT_MANIFEST_KEY)")
    s.add_argument("--out", "-o", help="write the COSE_Sign1 bytes here")
    s.add_argument("--actor", default="cli")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_export_manifest)

    s = sub.add_parser("verify-manifest", help="verify an exported COSE manifest")
    s.add_argument("file")
    s.add_argument("--public-key", required=True, help="base64url or hex Ed25519 public key")
    s.set_defaults(func=cmd_verify_manifest)

    s = sub.add_parser("doctor", help="check config, schema and state before running")
    s.set_defaults(func=cmd_doctor)

    s = sub.add_parser("cost", help="spend per agent and model, from run attestations")
    s.add_argument("--tenant", required=True)
    s.add_argument("--since", help="ISO-8601 timestamp with timezone")
    s.add_argument("--until", help="ISO-8601 timestamp with timezone")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_cost)

    s = sub.add_parser("explain", help="show why a request was refused")
    s.add_argument("decision_id", nargs="?", help="decision id (dec_...)")
    s.add_argument("--last", action="store_true", help="the most recent decision")
    s.set_defaults(func=cmd_explain)

    s = sub.add_parser("decisions", help="manage decision records")
    decisions_sub = s.add_subparsers(dest="decisions_command", required=True)
    prune = decisions_sub.add_parser("prune", help="delete decision records older than N days")
    prune.add_argument("--keep-days", type=int, default=90)
    prune.add_argument(
        "--yes", action="store_true", help="confirm a retention window under one day"
    )
    prune.set_defaults(func=cmd_decisions_prune)

    s = sub.add_parser("freeze", help="stop an agent (or a whole tenant) now")
    s.add_argument("agent", nargs="?", help="<tenant>/<name>; omit with --tenant for the tenant")
    s.add_argument("--tenant", help="freeze every agent in this tenant")
    s.add_argument("--reason", required=True)
    s.set_defaults(func=cmd_freeze)

    s = sub.add_parser("unfreeze", help="lift a freeze (two steps: --request then --request-id)")
    s.add_argument("agent", nargs="?", help="<tenant>/<name>; omit with --tenant")
    s.add_argument("--tenant", help="lift a tenant-wide freeze")
    s.add_argument("--request", action="store_true", help="ask; a security approver confirms")
    s.add_argument("--reason", help="why the unfreeze is requested (with --request)")
    s.add_argument("--request-id", type=int, help="approve an open request (security step)")
    s.set_defaults(func=cmd_unfreeze)

    s = sub.add_parser("frozen", help="list frozen agents")
    s.add_argument("--tenant")
    s.set_defaults(func=cmd_frozen)

    s = sub.add_parser("revocations", help="freeze events after a cursor")
    s.add_argument("--since", type=int, default=0)
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(func=cmd_revocations)

    s = sub.add_parser("agents", help="envanter")
    s.add_argument("--tenant")
    s.add_argument("--owner")
    s.set_defaults(func=cmd_agents)

    s = sub.add_parser("agent", help="one agent: active version, scopes, freeze state")
    s.add_argument("ref", help="<tenant>/<name>")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_agent)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    finally:
        close_pool()


if __name__ == "__main__":
    raise SystemExit(main())
