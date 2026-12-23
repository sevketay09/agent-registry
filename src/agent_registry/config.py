import os
from functools import lru_cache
from typing import Literal

from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

Role = Literal["runtime", "publisher", "security", "compliance"]


class ApiKey(BaseModel):
    """Bir API anahtarının kimliği, rolleri ve erişebildiği kiracılar."""

    actor: str = Field(min_length=1)
    roles: list[Role] = Field(min_length=1)
    tenants: list[str] = Field(min_length=1)


class Settings(BaseSettings):
    # `.env` kolaylık içindir; REGISTRY_ENV_FILE="" verilirse hiç okunmaz. Testler bunu
    # kullanır: geliştiricinin compose için bıraktığı .env, "anahtar yok" senaryolarını
    # sessizce bozuyordu (16 test kırmızıydı).
    model_config = SettingsConfigDict(
        env_file=os.getenv("REGISTRY_ENV_FILE", ".env") or None, extra="ignore"
    )

    # Yerel geliştirme varsayılanı: docker-compose'daki kimlik bilgileriyle aynı.
    # Gerçek parola kodda durmaz; üretimde DATABASE_URL ortamdan/secret'tan gelir.
    database_url: str = "postgresql://registry:registry@127.0.0.1:5433/agentregistry"
    # Gömülü varsayılan anahtar yoktur: boşsa HmacSigner/`serve` fail-closed davranır.
    registry_signing_key: str = ""
    # Rotasyon: aktif anahtar kimliği + kid -> anahtar eşlemesi (JSON).
    registry_signing_key_id: str = "default"
    registry_signing_keys: dict[str, str] = Field(default_factory=dict)
    # "hmac" (varsayılan), "cosign" veya "ed25519" (grant anahtar çiftiyle; istemci yalnız
    # public key taşır)
    signing_backend: Literal["hmac", "cosign", "ed25519"] = "hmac"
    cosign_key_path: str | None = None
    cosign_pub_key_path: str | None = None
    cosign_password: str = ""
    resolve_ttl_seconds: int = 300
    # Kapsam grant'ının ömrü; çevrimdışı önbellekle uyumlu olması için TTL ile aynı.
    resolve_grant_ttl_seconds: int = 300
    catalog_dir: str = "./catalogs"
    artifact_dir: str = "./artifacts"
    # Yeni sürümün eval başarı oranı, aktif sürümün altına bu kadar düşemez.
    eval_max_regression: float = 0.02
    eval_require_attestation: bool = False
    # Separate key for eval evidence attestations: manifest/grant signing key can stay
    # isolated. Empty falls back to the manifest signing backend (backward compatible).
    eval_signing_key: str = ""
    eval_signing_key_id: str = "eval"
    # Ed25519 eval evidence: directory of `<kid>.pub` files. CI holds the private key; the
    # registry only verifies. When set, HMAC evidence is refused. Unset = HMAC (above).
    eval_public_keys_dir: str | None = None
    # 1 = mevcut davranış; >1 ise terfi pending açılır ve farklı aktörler onaylar.
    promotion_required_approvals: int = 1
    promotion_approval_ttl_hours: int = 24
    # Webhook outbox: başarısız teslim geri çekilmesi ve üst deneme sınırı.
    webhook_retry_seconds: int = 60
    webhook_max_attempts: int = 5
    # Webhook sırlarını durağan hâlde şifreleyen Fernet anahtarı.
    registry_webhook_key: str = ""
    # İstek sertleştirme: gövde üst sınırı ve süreç içi hız sınırı (0 = kapalı).
    max_body_bytes: int = 1_048_576
    rate_limit_per_minute: int = 0
    # Webhook teslimatı link-local (bulut metadata) hedeflere ve HTTP yönlendirmesine kapalı.
    webhook_allow_link_local: bool = False
    # Çözme talebi: sahip ekip başlatır, güvenlik bu süre içinde onaylar.
    unfreeze_request_ttl_minutes: int = 60
    # Agent Manifest v0.2 ihracı: Ed25519 tohum dosyası ve SPIFFE güven alanı.
    # Anahtar yoksa ihraç ucu 503 döner — kendi kendine anahtar üretmek, imzayı anlamsız kılar.
    # Belgelenen ad `AGENT_MANIFEST_KEY`; alan adı farklı olduğu için alias şart, yoksa
    # pydantic yalnız `AGENT_MANIFEST_KEY_PATH`i okur ve kullanıcı sessizce "anahtar yok" alır.
    agent_manifest_key_path: str = Field(default="", validation_alias="AGENT_MANIFEST_KEY")
    agent_manifest_trust_domain: str = "docket.local"
    agent_manifest_ttl_days: int = 90
    # Bölge deployment'ı yoksa `default` bölgesine düş (varsayılan kapalı, fail-closed).
    region_fallback: bool = False
    # Açık bölge zinciri: {"eu": ["us", "default"]}. İstenen bölge boşsa sırayla denenir.
    region_failover: dict[str, list[str]] = {}
    # Grant imzası: Ed25519 özel/public anahtar yolları ve aktif kid.
    # Tanımlı değilse grant, manifest imza backend'ine düşer (geriye uyumlu).
    grant_signing_key_path: str | None = None
    grant_public_key_path: str | None = None
    grant_public_keys_dir: str | None = None
    grant_signing_key_id: str = "default"
    # OIDC: HS256 (test/küçük kurulum) veya JWKS (IdP); issuer/audience doğrulanır.
    oidc_issuer: str | None = None
    oidc_audience: str | None = None
    oidc_jwks_url: str | None = None
    oidc_hs256_secret: str | None = None
    # IdP'ler aynı şeyi farklı adla söyler: Keycloak `realm_access.roles`, Entra `roles`,
    # GitLab `groups`. Nokta yolu desteklenir; bilinmeyen rol adları sessizce düşer.
    oidc_roles_claim: str = "roles"
    oidc_tenants_claim: str = "tenants"
    oidc_jwks_ttl: float = 300.0
    oidc_jwks_timeout: float = 10.0
    # Yalnız güvenilen TLS sonlandırıcı arkasında: istemci sertifikası başlıkları.
    trust_client_cert_header: bool = False
    api_keys: dict[str, ApiKey] = Field(default_factory=dict, validation_alias="REGISTRY_API_KEYS")

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer or self.oidc_jwks_url or self.oidc_hs256_secret)


@lru_cache
def get_settings() -> Settings:
    return Settings()
