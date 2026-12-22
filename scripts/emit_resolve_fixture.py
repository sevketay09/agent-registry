"""TypeScript SDK'nın doğrulayacağı resolve yanıtını üretir (Python tarafı).

Amaç: iki dil arasındaki kanonik JSON sözleşmesini tek bir dosyada dondurmak.
Bu betik `sdk/typescript/test/fixtures/resolve-python.json` dosyasını yazar; node
testi onu `verifyEnvelopeText` ile doğrular, `tests/test_ts_parity.py` ise aynı
baytları yeniden üretip dosyayla karşılaştırır. Böylece sözleşme iki tarafta da
kilitli olur: Python biçimi değişirse fixture testi, JS biçimi değişirse node testi
düşer.

    uv run python scripts/emit_resolve_fixture.py           # yaz
    uv run python scripts/emit_resolve_fixture.py --check   # yalnız karşılaştır
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path

from docket.grants import issue_grant
from docket.manifest import AgentManifest
from docket.payload import build_signed_payload
from docket.signers import HmacSigner

FIXTURE = Path("sdk/typescript/test/fixtures/resolve-python.json")
KEY = "parity-key"
KID = "k1"
# Sabit tarih: fixture her koşuda aynı baytları üretsin, ama testte süresi geçmiş sayılmasın.
EXPIRES_AT = "2099-01-01T00:00:00+00:00"

MANIFEST = {
    "agent": "claim-triage",
    "version": "2.3.1",
    "owner": "hasar-operasyon",
    "tenant": "denizbank",
    "purpose": "Hasar ihbarını branşa ve uzmanlığa yönlendirir",
    "model_policy": {
        "primary": "small-classifier",
        "escalate_to": "large-reasoner",
        "budget_usd_per_task": 1.0,  # Python float: metinde "1.0" — JS'te int'e çöker
        "max_latency_p95_ms": 2500,  # Python int: metinde "2500"
    },
    "tools": ["policy_lookup", "claim_read", "branch_assign"],
    "data_scopes": ["claims:read", "branches:read", "branches:write"],
    "evals": {
        "suite": "claim-triage-v4",
        "min_success_rate": 0.92,
        "must_pass": ["regression-core"],
    },
    "human_gate": "tutar > 50.000 TL ise onay",
    "sla": {"availability": 99.5, "fallback": "insan kuyrugu"},
    "package_digest": "sha256:" + "a" * 64,
    "retirement": None,  # exclude_none: kanonik JSON'da görünmemeli
}


def build() -> dict:
    manifest = AgentManifest.model_validate(MANIFEST)
    body = manifest.model_dump(mode="json", exclude_none=True)
    manifest_hash = manifest.sha256()

    signer = HmacSigner(KEY, kid=KID)
    payload = build_signed_payload(
        agent=body["agent"],
        tenant=body["tenant"],
        version=body["version"],
        env="prod",
        manifest_hash=manifest_hash,
        expires_at=EXPIRES_AT,
        region="eu",
    )
    grant = issue_grant(
        signer=signer,
        agent=body["agent"],
        tenant=body["tenant"],
        version=body["version"],
        env="prod",
        scopes=body["data_scopes"],
        audience=body["tools"],
        expires_at=datetime.fromisoformat(EXPIRES_AT),
    )
    return {
        "agent": body["agent"],
        "tenant": body["tenant"],
        "version": body["version"],
        "env": "prod",
        "region": "eu",
        "manifest": body,
        "manifest_hash": manifest_hash,
        "signature": signer.sign(payload),
        "expires_at": EXPIRES_AT,
        "grant": grant,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="yazma, karşılaştır")
    args = parser.parse_args()

    text = json.dumps(build(), indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    if args.check:
        if not FIXTURE.exists():
            print(f"fixture yok: {FIXTURE}")
            return 1
        if FIXTURE.read_text(encoding="utf-8") != text:
            print(f"fixture bayat: {FIXTURE} (scripts/emit_resolve_fixture.py ile üret)")
            return 1
        print(f"fixture güncel: {FIXTURE}")
        return 0

    FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    FIXTURE.write_text(text, encoding="utf-8")
    print(f"yazıldı: {FIXTURE} ({len(text)} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
