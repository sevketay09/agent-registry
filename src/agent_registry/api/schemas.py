"""İstek gövdeleri."""

from datetime import date
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..manifest import AgentManifest


class AgentCreate(BaseModel):
    name: str
    tenant: str
    owner_team: str
    purpose: str = Field(min_length=10)
    criticality: str = "standard"
    data_classification: str = "internal"


class VersionCreate(BaseModel):
    manifest: AgentManifest
    git_commit: str | None = None


# Eval gövdesi bilinçli olarak ham dict: kanıt kuralları eval_result.py'de tek yerde
# yaşıyor. Pydantic modeli kullanınca `dataset_hash` gibi alanlar sessizce düşüyordu.


class PromoteIn(BaseModel):
    env: str = "prod"
    region: str = "default"
    canary_weight: int = Field(default=0, ge=0, le=100)


SubjectType = Literal["customer", "employee", "system"]


class AttestIn(BaseModel):
    # Bilinmeyen alan (özellikle `token`) sessizce kabul edilmez: 422.
    model_config = ConfigDict(extra="forbid")

    version: str = Field(min_length=1)
    manifest_hash: str = Field(min_length=1)
    env: str = "prod"
    region: str = "default"
    run_id: str = Field(min_length=1, max_length=200)
    # Sonuç: eski istemciler göndermez, 'unknown' olarak kalır (başarı sayılmaz).
    outcome: Literal["ok", "error", "aborted", "paused", "unknown"] = "unknown"
    # Duraklayıp devam eden koşunun parça numarası; göndermeyen istemci tek parçadır.
    attempt: int | None = Field(default=None, ge=1, le=2_147_483_647)
    error_code: str | None = Field(default=None, max_length=120)
    cost_usd: float | None = Field(default=None, ge=0)
    # "Kimin adına": çalıştırma bir müşteri/çalışan/sistem adına yapıldıysa.
    subject_type: SubjectType | None = None
    subject: str | None = Field(default=None, min_length=1, max_length=200)

    @model_validator(mode="after")
    def _subject_pair(self) -> "AttestIn":
        if (self.subject is None) != (self.subject_type is None):
            raise ValueError("subject and subject_type must be sent together")
        return self


class FreezeIn(BaseModel):
    reason: str = Field(min_length=3)


class ScopeIn(BaseModel):
    """Kapsamlı dondurmanın hedefi. `name="*"`: kiracıdaki bütün ajanlar."""

    model_config = ConfigDict(extra="forbid")

    tenant: str = Field(min_length=1)
    name: str = Field(min_length=1)
    scope_type: Literal["tool", "model", "write"]
    scope_value: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _value(self) -> "ScopeIn":
        if (self.scope_value is None) != (self.scope_type == "write"):
            raise ValueError(
                "scope_value is required for tool and model, and not allowed for write"
            )
        return self


class ScopedFreezeIn(ScopeIn):
    reason: str = Field(min_length=3)


class ScopedUnfreezeRequestIn(ScopeIn):
    reason: str | None = None


class GrantVerifyIn(BaseModel):
    token: str = Field(min_length=1)
    audience: str | None = None


ToolKind = Literal["read", "write", "egress"]
DataClass = Literal["public", "internal", "confidential", "pii"]


class ToolIn(BaseModel):
    owner: str = Field(min_length=1)
    description: str = ""
    # Onay: şema hash'i ve aracın istediği kapsamlar. Verilmezse önceki onay korunur.
    schema_hash: str | None = Field(default=None, min_length=8)
    required_scopes: list[str] | None = None
    # Hangi MCP sunucusu sunuyor; verilirse kayıtlı olmak zorunda.
    server: str | None = None
    # Yetenek üst verisi: politika ihracı kural 2/3/5'in girdisi. Verilmezse önceki değer korunur.
    kind: ToolKind | None = None
    data_class: DataClass | None = None
    production: bool | None = None
    version: str | None = Field(default=None, min_length=1)
    # Çıktısı güvenilmez mi (çağıran taraf koşuyu "tainted" sayar); yazması geri alınabilir mi.
    untrusted_output: bool | None = None
    reversible: bool | None = None


class SkillIn(BaseModel):
    """Beceri onayı: sahip, açıklama ve istediği kapsamlar.

    `required_scopes` boş olabilir (salt-okuma bir istem); ama sahip zorunlu — sahipsiz bir
    yetenek, kimsenin güncellemediği bir istem demektir.
    """

    owner: str = Field(min_length=1)
    description: str = ""
    required_scopes: list[str] = Field(default_factory=list)


class McpServerIn(BaseModel):
    transport: str = "http"
    endpoint: str = Field(min_length=1)
    fingerprint: str | None = None


class ToolObservationIn(BaseModel):
    """Runtime'ın gördüğü şema: hash + sunucu kimliği. `schema_hash` zorunlu."""

    schema_hash: str = Field(min_length=8)
    server: str | None = None
    fingerprint: str | None = None


class ModelIn(BaseModel):
    provider: str = Field(min_length=1)
    note: str = ""
    version: str | None = Field(default=None, min_length=1)
    released_at: date | None = None
    rolling: bool = False


class TeamIn(BaseModel):
    on_call: str = Field(min_length=1)
    allowed_scopes: list[str] = Field(default_factory=list)


class PolicyIn(BaseModel):
    rules: dict[str, Any]


class RuntimeApprovalIn(BaseModel):
    tenant: str = Field(min_length=1)
    trace_id: str = Field(min_length=1)
    tool: str = Field(min_length=1)
    args_digest: str = Field(min_length=1)
    requested_by: str = Field(min_length=1)
    ttl_seconds: int = Field(default=900, ge=30, le=86400)


class RuntimeDecisionIn(BaseModel):
    decision: str = Field(pattern="^(approve|deny)$")
    reason: str | None = None


class RuntimeConsumeIn(BaseModel):
    tenant: str = Field(min_length=1)
    trace_id: str = Field(min_length=1)
    tool: str = Field(min_length=1)
    args_digest: str = Field(min_length=1)


class WebhookIn(BaseModel):
    url: str = Field(min_length=1)
    secret: str = Field(min_length=16)
    events: list[str] = Field(default_factory=list)
    active: bool = True
