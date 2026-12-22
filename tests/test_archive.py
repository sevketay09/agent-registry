"""Audit arşivleme: dışa aktarır, silmez."""

from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agent_registry import archive, cli, store
from agent_registry.config import get_settings
from agent_registry.signers import get_signer
from agent_registry.transparency import root_payload


def _register(client):
    return client.post(
        "/v1/agents",
        json={
            "name": "claim-triage",
            "tenant": "denizbank",
            "owner_team": "hasar-operasyon",
            "purpose": "Hasar ihbarını branşa ve uzmanlığa yönlendirir",
        },
    )


def test_archive_exports_events_without_deleting_them(client, tmp_path, capsys):
    _register(client)
    out = tmp_path / "audit.jsonl"
    before = (datetime.now(UTC) + timedelta(minutes=1)).isoformat()

    code = cli.main(["archive-audit", "--before", before, "--out", str(out)])

    assert code == 0
    assert "archived 1 event(s)" in capsys.readouterr().out
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert rows[0]["action"] == "agent.register"
    assert store.audit_events() != []


def test_archive_before_everything_is_empty(client, tmp_path):
    _register(client)
    out = tmp_path / "old.jsonl"
    before = (datetime.now(UTC) - timedelta(days=1)).isoformat()

    assert cli.main(["archive-audit", "--before", before, "--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8") == ""


def test_archive_rejects_naive_timestamps(tmp_path, capsys):
    code = cli.main(
        ["archive-audit", "--before", "2026-11-01T00:00:00", "--out", str(tmp_path / "x")]
    )

    assert code == 2
    assert "timezone" in capsys.readouterr().err


def _archived(client, out):
    _register(client)
    before = (datetime.now(UTC) + timedelta(minutes=1)).isoformat()
    assert cli.main(["archive-audit", "--before", before, "--out", str(out)]) == 0
    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    manifest = json.loads(archive.manifest_path(out).read_text(encoding="utf-8"))
    return rows, manifest


def test_the_manifest_matches_the_signed_root_endpoint(client, security_client, tmp_path):
    out = tmp_path / "audit.jsonl"
    rows, manifest = _archived(client, out)
    root = security_client.get("/v1/transparency/root").json()

    assert manifest["root"]["tree_size"] == root["tree_size"]
    assert manifest["root"]["root_hash"] == root["root_hash"]
    # İmza gerçekten registry'nin anahtarıyla: kök gövdesi signer.verify'dan geçer.
    payload = root_payload(
        manifest["root"]["tree_size"], manifest["root"]["root_hash"], manifest["root"]["signed_at"]
    )
    get_signer(get_settings()).verify(payload, manifest["root"]["signature"])
    # Manifest'teki sayılar dosyayla aynı.
    assert manifest["line_count"] == len(rows) == 1
    assert manifest["last_audit_id"] == rows[0]["id"]
    assert manifest["file"] == "audit.jsonl"
    expected = "sha256:" + hashlib.sha256(out.read_bytes()).hexdigest()
    assert manifest["file_sha256"] == expected


def test_worm_delivery_creates_read_only_bundle_with_receipt(client, tmp_path, capsys):
    out = tmp_path / "audit.jsonl"
    _archived(client, out)
    worm = tmp_path / "worm"
    assert cli.main(["deliver-archive", str(out), "--worm-dir", str(worm), "--json"]) == 0
    receipt = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    delivery = Path(receipt["delivery_dir"])
    assert (delivery / "audit.jsonl").is_file() and (delivery / "receipt.json").is_file()
    assert receipt["file_sha256"].startswith("sha256:") and receipt["tree_size"] >= 1
    assert (delivery.stat().st_mode & 0o777) == 0o555
    assert ((delivery / "audit.jsonl").stat().st_mode & 0o777) == 0o444


def test_worm_s3_object_lock_delivery(client, tmp_path, capsys):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from agent_registry.archive import deliver_worm_s3

    out = tmp_path / "audit.jsonl"
    _archived(client, out)
    captured = []

    class Handler(BaseHTTPRequestHandler):
        def do_PUT(self):
            length = int(self.headers.get("content-length", "0"))
            body = self.rfile.read(length)
            captured.append(
                {
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
            )
            self.send_response(200)
            self.send_header("x-amz-version-id", f"v{len(captured)}")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        receipt = deliver_worm_s3(
            out,
            endpoint=f"http://127.0.0.1:{server.server_port}",
            bucket="docket-worm",
            access_key="AKIAEXAMPLE",
            secret_key="secret",
            region="eu-central-1",
            retention_days=30,
            prefix="audit",
        )
    finally:
        server.shutdown()
    assert len(captured) == 3 and receipt["mode"] == "s3-object-lock-compliance"
    assert (
        receipt["delivery_dir"].startswith("s3://docket-worm/audit/")
        and len(receipt["uploads"]) == 3
    )
    for req in captured:
        headers = req["headers"]
        assert req["path"].startswith("/docket-worm/audit/")
        assert headers["x-amz-object-lock-mode"] == "COMPLIANCE"
        assert headers["x-amz-object-lock-retain-until-date"].endswith("Z")
        assert headers["authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/")
        assert "x-amz-object-lock-mode" in headers["authorization"]  # part of SignedHeaders
    assert captured[-1]["path"].endswith("/receipt.json")


@pytest.mark.skipif(
    not os.environ.get("WORM_S3_ENDPOINT"),
    reason="set WORM_S3_* to run against a real Object Lock bucket (see ops/worm-s3)",
)
def test_real_s3_object_lock_delivery(client, tmp_path, capsys):
    out = tmp_path / "audit.jsonl"
    _archived(client, out)
    capsys.readouterr()
    receipt = archive.deliver_worm_s3(out, prefix=f"pytest-{int(time.time() * 1000)}")
    assert receipt["mode"] == "s3-object-lock-compliance"
    assert len(receipt["uploads"]) == 3
    assert all(u["status"] == 200 and u["version_id"] for u in receipt["uploads"])


def test_verify_archive_accepts_an_untouched_archive(client, tmp_path, capsys):
    out = tmp_path / "audit.jsonl"
    _archived(client, out)
    capsys.readouterr()

    code = cli.main(["verify-archive", str(out)])

    assert code == 0
    assert "archive ok: 1 event(s)" in capsys.readouterr().out


def test_verify_archive_json_reports_completeness(client, tmp_path, capsys):
    out = tmp_path / "audit.jsonl"
    rows, _manifest = _archived(client, out)
    capsys.readouterr()

    assert cli.main(["verify-archive", str(out), "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)

    assert summary["line_count"] == len(rows)
    assert summary["last_audit_id"] == rows[0]["id"]
    assert summary["complete"] is (summary["tree_size"] == len(rows))


def test_a_tampered_archive_fails_verification(client, tmp_path, capsys):
    out = tmp_path / "audit.jsonl"
    _archived(client, out)
    out.write_text(out.read_text(encoding="utf-8").replace("agent.register", "agent.unregister"))
    capsys.readouterr()

    code = cli.main(["verify-archive", str(out)])

    assert code == 2
    assert "digest mismatch" in capsys.readouterr().err


def test_a_tampered_manifest_root_fails_verification(client, tmp_path, capsys):
    out = tmp_path / "audit.jsonl"
    _archived(client, out)
    manifest = archive.manifest_path(out)
    body = json.loads(manifest.read_text(encoding="utf-8"))
    body["root"]["root_hash"] = body["root"]["root_hash"][:-1] + (
        "0" if body["root"]["root_hash"][-1] != "0" else "1"
    )
    manifest.write_text(json.dumps(body), encoding="utf-8")
    capsys.readouterr()

    code = cli.main(["verify-archive", str(out)])

    assert code == 2
    assert "root signature does not verify" in capsys.readouterr().err


def test_verify_archive_without_a_manifest_fails(client, tmp_path, capsys):
    out = tmp_path / "audit.jsonl"
    _archived(client, out)
    other = tmp_path / "copy.jsonl"
    other.write_bytes(out.read_bytes())
    capsys.readouterr()

    code = cli.main(["verify-archive", str(other)])

    assert code == 2
    assert "manifest not found" in capsys.readouterr().err


def test_an_empty_archive_still_has_a_signed_manifest(client, tmp_path, capsys):
    out = tmp_path / "old.jsonl"
    before = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    assert cli.main(["archive-audit", "--before", before, "--out", str(out)]) == 0
    manifest = json.loads(archive.manifest_path(out).read_text(encoding="utf-8"))
    capsys.readouterr()

    assert manifest["line_count"] == 0
    assert manifest["last_audit_id"] is None
    assert cli.main(["verify-archive", str(out)]) == 0
    assert "archive ok: 0 event(s)" in capsys.readouterr().out


def _synthetic(tmp_path, rows=None, root=None, file_name="audit.jsonl"):
    """DB'siz arşiv: gerçek dosya + manifest; kök imzası testte sahte doğrulayıcıyla."""
    out = tmp_path / file_name
    rows = rows if rows is not None else [{"id": 1, "action": "agent.register"}]
    out.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    root = root or {
        "tree_size": len(rows),
        "root_hash": "sha256:" + "a" * 64,
        "signed_at": "2026-12-18T00:00:00+00:00",
        "signature": "hmac-sha256:" + "f" * 64,
    }
    manifest = {
        "format": "docket-audit-archive/1",
        "created_at": "2026-12-18T00:00:01+00:00",
        "before": "2026-12-18T00:00:00+00:00",
        "file": file_name,
        "file_sha256": archive.file_digest(out),
        "line_count": len(rows),
        "last_audit_id": rows[-1]["id"] if rows and isinstance(rows[-1], dict) else None,
        "root": root,
    }
    archive.manifest_path(out).write_text(json.dumps(manifest), encoding="utf-8")
    return out, manifest


def _verify(out, expected):
    with pytest.raises(archive.ArchiveError, match=expected):
        archive.verify_archive(out, verify_root_signature=lambda root: None)


def test_synthetic_archive_verifies_and_the_root_verifier_is_called(tmp_path):
    out, _ = _synthetic(tmp_path)
    seen = []

    summary = archive.verify_archive(out, verify_root_signature=seen.append)

    assert summary["line_count"] == 1
    assert summary["complete"] is True
    assert seen and seen[0]["tree_size"] == 1


def test_verify_rejects_a_missing_archive(tmp_path):
    with pytest.raises(archive.ArchiveError, match="archive not found"):
        archive.verify_archive(tmp_path / "nope.jsonl", verify_root_signature=lambda root: None)


def test_verify_rejects_a_manifest_that_is_not_json(tmp_path):
    out, _ = _synthetic(tmp_path)
    archive.manifest_path(out).write_text("not json", encoding="utf-8")

    _verify(out, "not valid JSON")


def test_verify_rejects_an_unknown_format(tmp_path):
    out, manifest = _synthetic(tmp_path)
    manifest["format"] = "something-else"
    archive.manifest_path(out).write_text(json.dumps(manifest), encoding="utf-8")

    _verify(out, "unknown archive format")


def test_verify_rejects_a_manifest_for_another_file(tmp_path):
    out, manifest = _synthetic(tmp_path)
    manifest["file"] = "other.jsonl"
    archive.manifest_path(out).write_text(json.dumps(manifest), encoding="utf-8")

    _verify(out, "wrong file")


def test_verify_rejects_a_line_that_is_not_json(tmp_path):
    out, manifest = _synthetic(tmp_path)
    out.write_text("not json\n", encoding="utf-8")
    manifest["file_sha256"] = archive.file_digest(out)
    archive.manifest_path(out).write_text(json.dumps(manifest), encoding="utf-8")

    _verify(out, "line 1 is not valid JSON")


def test_verify_rejects_a_line_that_is_not_an_object(tmp_path):
    out, manifest = _synthetic(tmp_path, rows=[1, 2])
    manifest["last_audit_id"] = None
    archive.manifest_path(out).write_text(json.dumps(manifest), encoding="utf-8")

    _verify(out, "not an audit event object")


def test_verify_rejects_a_line_count_mismatch(tmp_path):
    out, manifest = _synthetic(tmp_path)
    manifest["line_count"] = 5
    archive.manifest_path(out).write_text(json.dumps(manifest), encoding="utf-8")

    _verify(out, "line count mismatch")


def test_verify_rejects_a_last_audit_id_mismatch(tmp_path):
    out, manifest = _synthetic(tmp_path)
    manifest["last_audit_id"] = 99
    archive.manifest_path(out).write_text(json.dumps(manifest), encoding="utf-8")

    _verify(out, "last audit id mismatch")


def test_verify_rejects_an_incomplete_root(tmp_path):
    out, manifest = _synthetic(tmp_path)
    del manifest["root"]["signature"]
    archive.manifest_path(out).write_text(json.dumps(manifest), encoding="utf-8")

    _verify(out, "root is incomplete")


def test_verify_rejects_a_tree_smaller_than_the_rows(tmp_path):
    out, manifest = _synthetic(tmp_path)
    manifest["root"]["tree_size"] = 0
    archive.manifest_path(out).write_text(json.dumps(manifest), encoding="utf-8")

    _verify(out, "smaller than the archived rows")
