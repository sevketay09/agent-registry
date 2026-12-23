"""Geriye uyumluluk: bu modül artık `docket.signers` içinde.

Sunucu paketi istemci kodunu tekrar etmez; burada kalan tek şey import yolunu
korumak. Yeni kod doğrudan `docket` kullanmalı.
"""

from pathlib import Path

from docket.signers import *  # noqa: F401,F403
from docket.signers import (
    Ed25519Signer,
    HmacSigner,
    SignerError,
    get_signer,
    load_grant_public_keys,
)


def _eval_public_keys(settings) -> dict:
    keys: dict = {}
    for path in sorted(Path(settings.eval_public_keys_dir).glob("*.pub")):
        keys.update(Ed25519Signer(public_key_path=path, kid=path.stem).verify_keys)
    if not keys:
        raise SignerError("eval_public_keys_dir holds no *.pub file")
    # A key that signs manifests or grants must not also vouch for eval results.
    manifest_keys = {k.public_bytes_raw() for k in load_grant_public_keys(settings).values()}
    shared = sorted(kid for kid, k in keys.items() if k.public_bytes_raw() in manifest_keys)
    if shared:
        raise SignerError(f"eval key is also a manifest/grant key: {shared}")
    return keys


def get_eval_signer(settings):
    """Eval evidence verifier: Ed25519 public keys, else a dedicated HMAC key, else the
    manifest signer."""
    if getattr(settings, "eval_public_keys_dir", None):
        return Ed25519Signer(
            kid=settings.eval_signing_key_id, verify_keys=_eval_public_keys(settings)
        )
    key = getattr(settings, "eval_signing_key", "")
    if key:
        kid = getattr(settings, "eval_signing_key_id", "eval")
        return HmacSigner(key, kid=kid, verify_keys={kid: key})
    return get_signer(settings)
