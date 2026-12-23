"""Eval kanıtı Ed25519 ile: CI imzalar, registry yalnız public key ile doğrular."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent_registry.config import get_settings
from agent_registry.eval_attestation import build_attestation
from agent_registry.signers import Ed25519Signer, SignerError, get_eval_signer, get_signer

from .conftest import EVAL, MANIFEST
from .test_eval_attestation import BASE, _register_and_version


def _keypair(directory, kid):
    directory.mkdir(exist_ok=True)
    key = Ed25519PrivateKey.generate()
    private = directory / f"{kid}.key"
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (directory / f"{kid}.pub").write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return Ed25519Signer(private_key_path=private, kid=kid)


def _signed(signer) -> dict:
    payload = dict(EVAL)
    payload["attestation"] = build_attestation(payload, signer)
    return payload


@pytest.fixture
def keys(tmp_path, monkeypatch):
    public = tmp_path / "eval"
    monkeypatch.setenv("EVAL_PUBLIC_KEYS_DIR", str(public))
    get_settings.cache_clear()
    yield public
    monkeypatch.undo()
    get_settings.cache_clear()


def _validate(client, evidence):
    return client.post(f"{BASE}/versions/2.3.1:validate", json=evidence)


def test_ed25519_evidence_is_accepted_and_hmac_refused(client, keys):
    ci = _keypair(keys, "eval-2026")
    _register_and_version(client)
    hmac_signed = _signed(get_signer(get_settings()))

    refused = _validate(client, hmac_signed)
    assert (refused.status_code, refused.json()["error"]) == (422, "eval_attestation")

    evidence = _signed(ci)
    assert evidence["attestation"]["signature"].startswith("ed25519:eval-2026:")
    assert _validate(client, evidence).status_code == 200
    # Terfi kapıyı aynı doğrulayıcıyla yeniden koşar.
    assert client.post(f"{BASE}/versions/2.3.1:promote", json={"env": "prod"}).status_code == 200


def test_old_evidence_verifies_after_a_rotation(client, keys):
    old = _keypair(keys, "k1")
    _register_and_version(client)
    evidence = _signed(old)
    _keypair(keys, "k2")
    (keys / "k1.key").unlink()
    (keys / "k2.key").unlink()  # registry'de özel anahtar yok

    assert _validate(client, evidence).status_code == 200
    assert client.post(f"{BASE}/versions/2.3.1:promote", json={"env": "prod"}).status_code == 200


def test_a_retired_or_unknown_key_is_refused(client, keys, tmp_path):
    _keypair(keys, "k1")
    stranger = _keypair(tmp_path / "other", "k1")
    _register_and_version(client)

    assert _validate(client, _signed(stranger)).status_code == 422


def test_the_evidence_key_cannot_sign_a_manifest(keys):
    ci = _keypair(keys, "eval-2026")
    signature = ci.sign("manifest payload")

    with pytest.raises(SignerError):
        get_signer(get_settings()).verify("manifest payload", signature)
    with pytest.raises(SignerError):
        get_eval_signer(get_settings()).sign(str(MANIFEST))


def test_an_evidence_key_that_is_also_the_grant_key_is_refused(keys, monkeypatch):
    _keypair(keys, "shared")
    monkeypatch.setenv("GRANT_PUBLIC_KEY_PATH", str(keys / "shared.pub"))
    get_settings.cache_clear()

    with pytest.raises(SignerError, match="also a manifest/grant key"):
        get_eval_signer(get_settings())


def test_a_configured_but_empty_key_directory_fails_closed(client, keys):
    keys.mkdir()
    _register_and_version(client)

    response = _validate(client, dict(EVAL))

    assert (response.status_code, response.json()["error"]) == (503, "signer_unavailable")


def test_the_offline_gate_reads_the_same_keys(keys, tmp_path, capsys):
    import json

    from agent_registry import cli

    ci = _keypair(keys, "k1")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(MANIFEST))
    evidence = tmp_path / "eval.json"
    evidence.write_text(json.dumps(_signed(ci)))

    cli.main(["gate", "--manifest", str(manifest), "--eval-result", str(evidence), "--json"])

    out = capsys.readouterr().out
    checks = {c["name"]: c for c in json.loads(out[out.index("{") :])["checks"]}
    assert checks["eval_evidence"]["passed"], checks["eval_evidence"]
