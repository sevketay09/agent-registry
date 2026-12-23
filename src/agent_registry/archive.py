"""İmzalı denetim arşivi: JSONL dosyası ve yanındaki manifest.

`docket archive-audit` olayları JSONL'e yazar (silmez) ve yanına
`<ad>.manifest.json` koyar: satır sayısı, son `audit_id`, dosyanın sha256 özeti ve o
andaki imzalı şeffaflık kökü (`/v1/transparency/root` yanıtıyla aynı gövde).
`verify_archive` dosyanın özetini, satır sayısını ve kök imzasını yeniden denetler;
arşiv sonradan değişirse doğrulama düşer.

WORM'a teslim operasyoneldir; docket yalnız "bu dosya o gün bu köke kadardı"
kanıtını üretir. Kök bütün defteri kapsar — arşiv defterin tamamıysa
`line_count == root.tree_size` olur; tek satırın kökte olduğunu `/v1/transparency/proof`
söyler.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .transparency import (
    matching_leaf,
    merkle_root,
    root_payload,
    verify_consistency,
)

# 1: yalnız dosya özeti ve kök imzası. 2: her satır imzalı köke karşı da denetlenir.
FORMAT = "docket-audit-archive/1"
SEALED_FORMAT = "docket-audit-archive/2"


class ArchiveError(Exception):
    """Arşiv ya da manifest tutarsız: doğrulama düşer."""


def manifest_path(jsonl_path: str | Path) -> Path:
    """JSONL'in yanındaki manifest: `audit.jsonl` → `audit.manifest.json`."""
    return Path(jsonl_path).with_suffix(".manifest.json")


def file_digest(path: str | Path) -> str:
    return "sha256:" + hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_manifest(
    jsonl_path: str | Path,
    *,
    before: str,
    row_count: int,
    last_audit_id: int | None,
    root: dict[str, Any],
    created_at: str | None = None,
    seal: dict[str, Any] | None = None,
) -> Path:
    """Manifest'i yazar ve yolunu döner; kök, çağıranın verdiği imzalı köktür."""
    path = Path(jsonl_path)
    manifest = {
        "format": SEALED_FORMAT if seal is not None else FORMAT,
        **(seal or {}),
        "created_at": created_at or datetime.now(UTC).isoformat(),
        "before": before,
        "file": path.name,
        "file_sha256": file_digest(path),
        "line_count": row_count,
        "last_audit_id": last_audit_id,
        "root": {
            "tree_size": root["tree_size"],
            "root_hash": root["root_hash"],
            "signed_at": root["signed_at"],
            "signature": root["signature"],
        },
    }
    target = manifest_path(path)
    target.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target


def _verify_root_signature(root: dict[str, Any]) -> None:
    from .config import get_settings
    from .signers import SignerError, get_signer

    payload = root_payload(root["tree_size"], root["root_hash"], root["signed_at"])
    try:
        get_signer(get_settings()).verify(payload, root["signature"])
    except SignerError as exc:
        raise ArchiveError(f"root signature does not verify: {exc}") from exc


def _verify_rows(rows: list[dict[str, Any]], manifest: dict[str, Any]) -> int:
    """Satırları mühre, mührü imzalı köke karşı denetler; mühürsüz eski satır sayısını döndürür."""
    try:
        sealed = {int(audit_id): str(leaf) for audit_id, leaf in manifest["tree_prefix"]}
        leaves = [str(leaf) for _, leaf in manifest["tree_prefix"]]
        unsealed = set(manifest["unsealed_ids"])
        proof = list(manifest["consistency"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ArchiveError(f"manifest seal is incomplete: {exc}") from exc
    skipped = 0
    for number, row in enumerate(rows, start=1):
        try:
            audit_id = int(row["id"])
            old = int(row["leaf_version"]) == 1
            if audit_id in sealed:
                leaf = matching_leaf(
                    {**row, "ts": datetime.fromisoformat(row["ts"])}, sealed[audit_id]
                )
                if leaf is None:
                    raise ArchiveError(f"line {number} does not match its leaf in the signed root")
            elif audit_id in unsealed and old:
                skipped += 1
            else:
                raise ArchiveError(f"line {number} is not covered by the signed root")
        except (KeyError, TypeError, ValueError) as exc:
            raise ArchiveError(f"line {number} cannot be checked: {exc}") from exc
    root = manifest["root"]
    if leaves and not verify_consistency(
        len(leaves), merkle_root(leaves), root["tree_size"], root["root_hash"], proof
    ):
        raise ArchiveError("the archived leaves are not part of the signed root")
    return skipped


def verify_archive(
    jsonl_path: str | Path,
    *,
    verify_root_signature: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Manifest'i ve dosyayı denetler; özet döner, tutarsızlıkta ArchiveError."""
    path = Path(jsonl_path)
    target = manifest_path(path)
    if not path.exists():
        raise ArchiveError(f"archive not found: {path}")
    if not target.exists():
        raise ArchiveError(f"manifest not found: {target}")
    try:
        manifest = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ArchiveError(f"manifest is not valid JSON: {exc}") from exc
    if manifest.get("format") not in (FORMAT, SEALED_FORMAT):
        raise ArchiveError(f"unknown archive format: {manifest.get('format')!r}")
    if manifest.get("file") != path.name:
        raise ArchiveError(
            f"manifest names {manifest.get('file')!r}, not {path.name!r}: "
            "wrong file for this manifest"
        )

    actual_digest = file_digest(path)
    if actual_digest != manifest.get("file_sha256"):
        raise ArchiveError(
            "archive digest mismatch: the file changed after the manifest was written"
        )

    rows: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ArchiveError(f"line {number} is not valid JSON: {exc}") from exc
        if not isinstance(row, dict):
            raise ArchiveError(f"line {number} is not an audit event object")
        rows.append(row)
    if len(rows) != manifest.get("line_count"):
        raise ArchiveError(
            f"line count mismatch: manifest says {manifest.get('line_count')}, file has {len(rows)}"
        )
    last_id = rows[-1].get("id") if rows else None
    if last_id != manifest.get("last_audit_id"):
        raise ArchiveError(
            "last audit id mismatch: "
            f"manifest says {manifest.get('last_audit_id')}, file has {last_id}"
        )

    root = manifest.get("root")
    if not isinstance(root, dict) or not {
        "tree_size",
        "root_hash",
        "signed_at",
        "signature",
    } <= set(root):
        raise ArchiveError("manifest root is incomplete")
    if not isinstance(root["tree_size"], int) or root["tree_size"] < len(rows):
        raise ArchiveError("manifest root tree_size is smaller than the archived rows")
    verifier = verify_root_signature or _verify_root_signature
    verifier(root)
    content_verified = not rows
    unsealed = 0
    if manifest["format"] == SEALED_FORMAT:
        unsealed = _verify_rows(rows, manifest)
        content_verified = not unsealed
    elif any("leaf_version" in row for row in rows):
        raise ArchiveError(f"rows carry a leaf version but the manifest format is {FORMAT!r}")
    return {
        "content_verified": content_verified,
        "unsealed_rows": unsealed,
        "file": str(path),
        "manifest": str(target),
        "line_count": len(rows),
        "last_audit_id": last_id,
        "tree_size": root["tree_size"],
        "root_hash": root["root_hash"],
        "complete": root["tree_size"] == len(rows),
    }


def deliver_worm(
    jsonl_path: str | Path, worm_dir: str | Path, *, delivered_at: str | None = None
) -> dict[str, Any]:
    """Verify the archive; deliver a read-only bundle and receipt to a write-once directory."""
    summary = verify_archive(jsonl_path)
    src = Path(jsonl_path)
    man = manifest_path(src)
    ts = delivered_at or datetime.now(UTC).isoformat()
    stamp = datetime.fromisoformat(ts).strftime("%Y%m%dT%H%M%SZ")
    digest = hashlib.sha256(src.read_bytes()).hexdigest()
    dest = Path(worm_dir) / f"delivery-{stamp}-{digest[:8]}"
    dest.mkdir(parents=True, exist_ok=False)
    shutil.copy2(src, dest / src.name)
    shutil.copy2(man, dest / man.name)
    receipt = {
        "format": "docket-worm-receipt/1",
        "delivered_at": ts,
        "file": src.name,
        "file_sha256": "sha256:" + digest,
        "manifest": man.name,
        "manifest_sha256": "sha256:" + hashlib.sha256(man.read_bytes()).hexdigest(),
        "root_hash": summary["root_hash"],
        "tree_size": summary["tree_size"],
        "retention": (
            "write-once (read-only files, 0555 directory; "
            "ship to S3 Object Lock/NetApp SnapLock for external WORM)"
        ),
    }
    receipt_path = dest / "receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for path in (dest / src.name, dest / man.name, receipt_path):
        os.chmod(path, 0o444)
    os.chmod(dest, 0o555)
    return {"delivery_dir": str(dest), "receipt": str(receipt_path), **receipt}


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_put_headers(
    url: str, payload: bytes, region: str, access_key: str, secret_key: str, extra: dict[str, str]
) -> dict[str, str]:
    """AWS Signature Version 4 headers for an S3 path-style PUT (stdlib only)."""
    parsed = urllib.parse.urlparse(url)
    now = datetime.now(UTC)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(payload).hexdigest()
    headers = {
        "host": parsed.netloc,
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        **extra,
    }
    lowered = {k.lower(): str(v).strip() for k, v in headers.items()}
    signed_headers = ";".join(sorted(lowered))
    canonical_headers = "".join(f"{k}:{lowered[k]}\n" for k in sorted(lowered))
    canonical_uri = urllib.parse.quote(parsed.path or "/", safe="/~")
    canonical_request = "\n".join(
        ["PUT", canonical_uri, parsed.query, canonical_headers, signed_headers, payload_hash]
    )
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )
    signing_key = _hmac(
        _hmac(_hmac(_hmac(("AWS4" + secret_key).encode("utf-8"), date_stamp), region), "s3"),
        "aws4_request",
    )
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return {k: v for k, v in headers.items()}


def _s3_put(
    endpoint: str,
    bucket: str,
    key: str,
    payload: bytes,
    *,
    region: str,
    access_key: str,
    secret_key: str,
    retain_until: str,
    content_type: str,
) -> dict[str, Any]:
    url = f"{endpoint.rstrip('/')}/{bucket}/{key.lstrip('/')}"
    headers = _sigv4_put_headers(
        url,
        payload,
        region,
        access_key,
        secret_key,
        {
            "content-type": content_type,
            "x-amz-object-lock-mode": "COMPLIANCE",
            "x-amz-object-lock-retain-until-date": retain_until,
            "x-amz-meta-sha256": "sha256:" + hashlib.sha256(payload).hexdigest(),
        },
    )
    req = urllib.request.Request(url, data=payload, headers=headers, method="PUT")
    try:
        with urllib.request.urlopen(req, timeout=30) as res:  # noqa: S310 - configured endpoint
            return {
                "key": key,
                "status": res.status,
                "version_id": res.headers.get("x-amz-version-id"),
                "sha256": headers["x-amz-meta-sha256"],
            }
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:300]
        raise ArchiveError(f"S3 Object Lock PUT failed for {key}: HTTP {exc.code} {body}") from exc
    except OSError as exc:
        raise ArchiveError(f"S3 endpoint unreachable: {exc}") from exc


def deliver_worm_s3(
    jsonl_path: str | Path,
    *,
    endpoint: str | None = None,
    bucket: str | None = None,
    access_key: str | None = None,
    secret_key: str | None = None,
    region: str | None = None,
    retention_days: int | None = None,
    prefix: str | None = None,
    delivered_at: str | None = None,
) -> dict[str, Any]:
    """Deliver the verified archive to an S3-compatible bucket with Object Lock (COMPLIANCE)."""
    endpoint = endpoint or os.environ.get("WORM_S3_ENDPOINT", "")
    bucket = bucket or os.environ.get("WORM_S3_BUCKET", "")
    access_key = access_key or os.environ.get("WORM_S3_ACCESS_KEY", "")
    secret_key = secret_key or os.environ.get("WORM_S3_SECRET_KEY", "")
    region = region or os.environ.get("WORM_S3_REGION", "us-east-1")
    retention_days = int(retention_days or os.environ.get("WORM_RETENTION_DAYS", "3650"))
    prefix = (
        prefix if prefix is not None else os.environ.get("WORM_S3_PREFIX", "docket-archive/")
    ).strip("/")
    if not all([endpoint, bucket, access_key, secret_key]):
        raise ArchiveError("WORM S3 delivery needs endpoint, bucket, access key and secret key")
    summary = verify_archive(jsonl_path)
    src = Path(jsonl_path)
    man = manifest_path(src)
    ts = delivered_at or datetime.now(UTC).isoformat()
    stamp = datetime.fromisoformat(ts).strftime("%Y%m%dT%H%M%SZ")
    digest = hashlib.sha256(src.read_bytes()).hexdigest()
    root_key = f"{prefix}/{stamp}-{digest[:8]}" if prefix else f"{stamp}-{digest[:8]}"
    retain_until = (datetime.now(UTC) + timedelta(days=retention_days)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    uploads: list[dict[str, Any]] = []
    uploads.append(
        _s3_put(
            endpoint,
            bucket,
            f"{root_key}/{src.name}",
            src.read_bytes(),
            region=region,
            access_key=access_key,
            secret_key=secret_key,
            retain_until=retain_until,
            content_type="application/x-ndjson",
        )
    )
    uploads.append(
        _s3_put(
            endpoint,
            bucket,
            f"{root_key}/{man.name}",
            man.read_bytes(),
            region=region,
            access_key=access_key,
            secret_key=secret_key,
            retain_until=retain_until,
            content_type="application/json",
        )
    )
    receipt = {
        "format": "docket-worm-receipt/1",
        "mode": "s3-object-lock-compliance",
        "delivered_at": ts,
        "endpoint": endpoint,
        "bucket": bucket,
        "prefix": root_key + "/",
        "file": src.name,
        "file_sha256": "sha256:" + digest,
        "manifest": man.name,
        "manifest_sha256": "sha256:" + hashlib.sha256(man.read_bytes()).hexdigest(),
        "root_hash": summary["root_hash"],
        "tree_size": summary["tree_size"],
        "retention_until": retain_until,
        "retention_days": retention_days,
        "uploads": uploads,
    }
    receipt_payload = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
    uploads.append(
        _s3_put(
            endpoint,
            bucket,
            f"{root_key}/receipt.json",
            receipt_payload,
            region=region,
            access_key=access_key,
            secret_key=secret_key,
            retain_until=retain_until,
            content_type="application/json",
        )
    )
    return {
        "delivery_dir": f"s3://{bucket}/{root_key}/",
        "receipt": f"s3://{bucket}/{root_key}/receipt.json",
        **receipt,
    }
