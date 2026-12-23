"""Denetim `detail`i mührün içinde: yaprak sürümü, yükseltme ve arşiv doğrulaması."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest

from agent_registry import archive, cli, db, service, store
from agent_registry.config import get_settings
from agent_registry.signers import get_signer
from agent_registry.transparency import merkle_root, node_hash, verify_inclusion

from .conftest import SECURITY

SQL_DIR = Path(__file__).resolve().parents[1] / "sql"


def _audit(n: int = 1, **detail):
    for i in range(n):
        store.insert_audit(
            actor="t",
            action="version.resolve",
            object_type="version",
            object_id="denizbank/a@1.0.0",
            detail={"n": i, **detail},
        )


def _ids() -> list[int]:
    return sorted(e["id"] for e in store.audit_events(limit=1000))


def _tamper(audit_id: int, **columns):
    """Trigger'ı düşürebilen süper yönetici: tetikleyiciyi kapatıp satırı yeniden yazar."""
    sets = ", ".join(f"{name} = %s" for name in columns)
    with db.pool().connection() as conn:
        conn.execute("ALTER TABLE audit_event DISABLE TRIGGER audit_event_no_update")
        conn.execute(f"UPDATE audit_event SET {sets} WHERE id = %s", (*columns.values(), audit_id))
        conn.execute("ALTER TABLE audit_event ENABLE TRIGGER audit_event_no_update")


def _released_leaf(row: dict) -> str:
    """v0.10.2'nin yaprağı, o sürümün koduna bağlı olmadan."""
    body = {
        key: row[key]
        for key in (
            "id",
            "actor",
            "action",
            "object_type",
            "object_id",
            "before_hash",
            "after_hash",
        )
    }
    body["ts"] = row["ts"].isoformat()
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(("leaf:" + text).encode()).hexdigest()


def _dev_leaf(row: dict) -> str:
    """Bu daldaki yayınlanmamış kod: `detail_hash` anahtarı var ama hep boş."""
    body = {
        key: row[key]
        for key in (
            "id",
            "actor",
            "action",
            "object_type",
            "object_id",
            "before_hash",
            "after_hash",
        )
    }
    body |= {"detail_hash": None, "ts": row["ts"].isoformat()}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(("leaf:" + text).encode()).hexdigest()


def _proof(client, audit_id):
    return client.get("/v1/transparency/proof", params={"audit_id": audit_id}, headers=SECURITY)


def _root(client):
    response = client.get("/v1/transparency/root", headers=SECURITY)
    assert response.status_code == 200, response.text
    return response.json()


def test_a_new_leaf_covers_detail(client):
    _audit(3)
    body = _proof(client, _ids()[1]).json()

    assert body["leaf"]["leaf_version"] == 2
    assert body["leaf"]["detail_hash"] == ("sha256:" + hashlib.sha256(b'{"n":1}').hexdigest())
    assert verify_inclusion(body["leaf_hash"], body["index"], body["proof"], body["root_hash"])


@pytest.mark.parametrize("position", [0, -1])
def test_changing_detail_of_a_new_row_breaks_verification(client, position):
    _audit(3)
    _root(client)
    target = _ids()[position]
    _tamper(target, detail=psycopg.types.json.Jsonb({"n": 99}))

    response = _proof(client, target)

    assert (response.status_code, response.json()["error"]) == (503, "transparency_log_diverged")


def test_calling_a_new_row_old_does_not_hide_the_change(client):
    _audit(3)
    _root(client)
    target = _ids()[0]
    _tamper(target, detail=psycopg.types.json.Jsonb({"n": 99}), leaf_version=1)

    assert _proof(client, target).status_code == 503


def test_a_row_committed_late_is_still_sealed(client):
    """Küçük kimlikli satır, büyük kimlikli olandan sonra commit edilse de ağaca girer."""
    import threading

    done = threading.Event()

    def _sync():
        service.transparency_root()
        done.set()

    with db.transaction():
        _audit()
        other = psycopg.connect(get_settings().database_url)
        worker = threading.Thread(target=_sync)
        worker.start()
        assert not done.wait(0.5), "the tree was built past an uncommitted audit row"
        other.close()
    worker.join(10)

    assert done.is_set()
    assert service.transparency_root()["tree_size"] == 1


# -- yükseltme: önceki şemada, ağacı kurulmuş veritabanı ----------------------


@pytest.fixture
def previous_schema(monkeypatch):
    """001..032 ile kurulu ayrı bir şema; `migrate()` kalanları uygular."""
    url = get_settings().database_url
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute("DROP SCHEMA IF EXISTS upgrade CASCADE")
        conn.execute("CREATE SCHEMA upgrade")
    db.close_pool()
    monkeypatch.setenv("DATABASE_URL", url + "?options=-csearch_path%3Dupgrade")
    get_settings.cache_clear()
    with db.pool().connection() as conn:
        for path in sorted(SQL_DIR.glob("*.sql")):
            if path.name < "033":
                conn.execute(path.read_text(encoding="utf-8"))
    yield db.init_schema
    db.close_pool()
    monkeypatch.undo()
    get_settings.cache_clear()
    with psycopg.connect(url, autocommit=True) as conn:
        conn.execute("DROP SCHEMA upgrade CASCADE")


def _old_insert(n: int = 1):
    """Eski sürümün INSERT'i: `leaf_version` yazmaz."""
    with db.pool().connection() as conn:
        for i in range(n):
            conn.execute(
                """INSERT INTO audit_event (actor, action, object_type, object_id, detail)
                   VALUES ('old', 'version.resolve', 'version', 'denizbank/a@1', %s)""",
                (psycopg.types.json.Jsonb({"n": i}),),
            )


def _old_sync(leaf) -> str:
    """Eski sürümün ağaç yazımı: düğümde `leaf_version` yok. Kökü döndürür."""
    with db.pool().connection() as conn:
        rows = conn.execute("SELECT * FROM audit_event ORDER BY id").fetchall()
        have = conn.execute(
            "SELECT count(*) AS n FROM transparency_node WHERE level = 0"
        ).fetchone()["n"]
        leaves = [leaf(row) for row in rows]
        for idx in range(have, len(rows)):
            level, position, value = 0, idx, leaves[idx]
            conn.execute(
                "INSERT INTO transparency_node (level, idx, audit_id, hash) VALUES (0,%s,%s,%s)",
                (idx, rows[idx]["id"], value),
            )
            while position % 2 == 1:
                left = conn.execute(
                    "SELECT hash FROM transparency_node WHERE level = %s AND idx = %s",
                    (level, position - 1),
                ).fetchone()["hash"]
                value = node_hash(left, value)
                level, position = level + 1, position // 2
                conn.execute(
                    "INSERT INTO transparency_node (level, idx, hash) VALUES (%s,%s,%s)",
                    (level, position, value),
                )
    return merkle_root(leaves)


@pytest.mark.parametrize("leaf", [_released_leaf, _dev_leaf])
def test_the_upgrade_keeps_the_historic_root(client, previous_schema, leaf):
    _old_insert(5)
    historic = _old_sync(leaf)
    _old_insert(2)  # ağaca henüz girmemiş eski satırlar

    previous_schema()

    body = client.get(
        "/v1/transparency/consistency", params={"from_size": 5}, headers=SECURITY
    ).json()
    assert body["from_root"] == historic
    assert body["tree_size"] == 7
    _audit()
    for audit_id in _ids():
        proof = _proof(client, audit_id).json()
        assert verify_inclusion(
            proof["leaf_hash"], proof["index"], proof["proof"], proof["root_hash"]
        ), audit_id


def test_an_old_instance_cannot_add_a_new_row_to_the_tree(previous_schema):
    previous_schema()
    _audit()

    with pytest.raises(psycopg.errors.RaiseException, match="leaf version"):
        _old_sync(_released_leaf)

    assert service.transparency_root()["tree_size"] == 1


def test_an_old_instance_may_keep_writing_rows_after_the_migration(client, previous_schema):
    previous_schema()
    _audit()
    _old_insert()
    _root(client)

    old = _proof(client, _ids()[-1]).json()

    assert "detail_hash" not in old["leaf"]
    assert verify_inclusion(old["leaf_hash"], old["index"], old["proof"], old["root_hash"])


# -- arşiv --------------------------------------------------------------------


def _archive(out: Path, *, before=None, limit=10_000):
    before = before or (datetime.now(UTC) + timedelta(minutes=1)).isoformat()
    assert (
        cli.main(["archive-audit", "--before", before, "--out", str(out), "--limit", str(limit)])
        == 0
    )
    return json.loads(archive.manifest_path(out).read_text())


def _rewrite(out: Path, manifest: dict, line: int, change) -> None:
    """Arşivi değiştirip özeti de güncelleyen biri: yalnız kök imzası onu tutar."""
    rows = [json.loads(text) for text in out.read_text().splitlines()]
    change(rows[line])
    out.write_text("".join(json.dumps(row) + "\n" for row in rows))
    manifest["file_sha256"] = archive.file_digest(out)
    archive.manifest_path(out).write_text(json.dumps(manifest))


@pytest.mark.parametrize("limit", [10_000, 3])
def test_an_archive_verifies_its_rows_against_the_signed_root(tmp_path, limit):
    _audit(5)
    out = tmp_path / "a.jsonl"
    manifest = _archive(out, limit=limit)

    summary = archive.verify_archive(out)

    assert manifest["format"] == "docket-audit-archive/2"
    assert summary["content_verified"] is True
    assert summary["line_count"] == min(5, limit)

    _rewrite(out, manifest, 1, lambda row: row["detail"].update(n=99))
    with pytest.raises(archive.ArchiveError, match="line 2"):
        archive.verify_archive(out)


def test_a_new_row_cannot_be_passed_off_as_old_in_an_archive(tmp_path):
    _audit(3)
    out = tmp_path / "a.jsonl"
    manifest = _archive(out)

    def _as_old(row):
        row["detail"] = {"n": 99}
        row["leaf_version"] = 1

    _rewrite(out, manifest, 0, _as_old)
    with pytest.raises(archive.ArchiveError, match="line 1"):
        archive.verify_archive(out)

    downgraded = {**manifest, "format": "docket-audit-archive/1"}
    _rewrite(out, downgraded, 0, lambda row: row.update(leaf_version=2))
    with pytest.raises(archive.ArchiveError, match="format"):
        archive.verify_archive(out)


def test_an_archive_over_old_rows_verifies_both_kinds(tmp_path, previous_schema):
    _old_insert(3)
    _old_sync(_released_leaf)
    previous_schema()
    _audit(2)
    out = tmp_path / "a.jsonl"
    manifest = _archive(out)

    assert archive.verify_archive(out)["content_verified"] is True

    _rewrite(out, manifest, 0, lambda row: row.update(actor="someone-else"))
    with pytest.raises(archive.ArchiveError, match="line 1"):
        archive.verify_archive(out)


def test_an_archive_written_before_this_change_still_verifies(tmp_path):
    """Eski biçim: satırlarda `leaf_version` yok, manifestte mühür yok."""
    out = tmp_path / "audit.jsonl"
    out.write_text(json.dumps({"id": 1, "action": "agent.register", "detail": {"a": 1}}) + "\n")
    signed_at = "2026-12-01T00:00:00+00:00"
    root_hash = "sha256:" + "a" * 64
    payload = json.dumps(
        {"tree_size": 4, "root_hash": root_hash, "signed_at": signed_at},
        sort_keys=True,
        separators=(",", ":"),
    )
    archive.write_manifest(
        out,
        before=signed_at,
        row_count=1,
        last_audit_id=1,
        root={
            "tree_size": 4,
            "root_hash": root_hash,
            "signed_at": signed_at,
            "signature": get_signer(get_settings()).sign(payload),
        },
    )

    summary = archive.verify_archive(out)

    assert summary["content_verified"] is False
