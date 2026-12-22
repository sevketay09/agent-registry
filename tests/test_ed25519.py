"""Ed25519 grant imzası ve JWKS."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent_registry.config import Settings
from agent_registry.grants import GrantError, issue_grant, verify_grant
from agent_registry.signers import (
    Ed25519Signer,
    HmacSigner,
    SignerError,
    get_grant_signer,
    get_signer,
    grant_jwks,
)


def _keypair(directory: Path, kid: str = "k1") -> tuple[Path, Path]:
    key = Ed25519PrivateKey.generate()
    private_path = directory / f"{kid}.key"
    public_path = directory / f"{kid}.pub"
    private_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return private_path, public_path


def test_sign_and_verify_with_public_key_only(tmp_path):
    private_path, public_path = _keypair(tmp_path)
    signer = Ed25519Signer(private_key_path=private_path, kid="k1")

    signature = signer.sign("payload")
    Ed25519Signer(public_key_path=public_path, kid="k1").verify("payload", signature)

    assert signature.startswith("ed25519:k1:")


def test_tampered_payload_is_rejected(tmp_path):
    private_path, public_path = _keypair(tmp_path)
    signature = Ed25519Signer(private_key_path=private_path, kid="k1").sign("payload")

    with pytest.raises(SignerError, match="does not match"):
        Ed25519Signer(public_key_path=public_path, kid="k1").verify("tampered", signature)


def test_unknown_kid_is_rejected(tmp_path):
    private_path, _ = _keypair(tmp_path, "k1")
    _, other_public = _keypair(tmp_path, "k2")
    signature = Ed25519Signer(private_key_path=private_path, kid="k1").sign("payload")

    with pytest.raises(SignerError, match="unknown signing key id"):
        Ed25519Signer(public_key_path=other_public, kid="k2").verify("payload", signature)


def test_grant_roundtrip_with_ed25519(tmp_path):
    private_path, public_path = _keypair(tmp_path)
    grant = issue_grant(
        signer=Ed25519Signer(private_key_path=private_path, kid="k1"),
        agent="claim-triage",
        tenant="denizbank",
        version="2.3.1",
        env="prod",
        scopes=["claims:read"],
        audience=["claims-service"],
        expires_at=datetime.now(UTC) + timedelta(seconds=60),
    )

    claims = verify_grant(
        grant["token"],
        Ed25519Signer(public_key_path=public_path, kid="k1"),
        audience="claims-service",
    )

    assert claims["scopes"] == ["claims:read"]


def test_tampered_grant_is_rejected(tmp_path):
    private_path, public_path = _keypair(tmp_path)
    grant = issue_grant(
        signer=Ed25519Signer(private_key_path=private_path, kid="k1"),
        agent="claim-triage",
        tenant="denizbank",
        version="2.3.1",
        env="prod",
        scopes=[],
        audience=[],
        expires_at=datetime.now(UTC) + timedelta(seconds=60),
    )
    token = grant["token"]
    tampered = token[:-1] + ("0" if token[-1] != "0" else "1")

    with pytest.raises(GrantError, match="signature"):
        verify_grant(tampered, Ed25519Signer(public_key_path=public_path, kid="k1"))


def test_grant_jwks_exposes_the_public_key(tmp_path):
    private_path, _ = _keypair(tmp_path)
    settings = Settings(
        _env_file=None,
        grant_signing_key_path=str(private_path),
        grant_signing_key_id="k1",
        registry_signing_key="hmac-key",
    )

    jwks = grant_jwks(settings)

    assert jwks["keys"][0]["kid"] == "k1"
    assert jwks["keys"][0]["kty"] == "OKP"
    assert jwks["keys"][0]["crv"] == "Ed25519"
    assert jwks["keys"][0]["x"]


def test_get_grant_signer_falls_back_to_the_manifest_backend(tmp_path):
    settings = Settings(
        _env_file=None,
        registry_signing_key="hmac-key",
        registry_signing_key_id="default",
    )

    assert isinstance(get_grant_signer(settings), HmacSigner)


def test_ed25519_backend_signs_manifests_with_the_grant_key(tmp_path):
    private, _ = _keypair(tmp_path)
    settings = Settings(
        _env_file=None, signing_backend="ed25519", grant_signing_key_path=str(private)
    )
    signer = get_signer(settings)
    assert isinstance(signer, Ed25519Signer)
    signer.verify("payload", signer.sign("payload"))
    with pytest.raises(SignerError):
        get_signer(Settings(_env_file=None, signing_backend="ed25519"))
