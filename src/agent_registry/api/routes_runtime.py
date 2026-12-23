"""Çalışma zamanı uçları: resolve, attestation ve grant doğrulama."""

from fastapi import APIRouter, Query, Request

from .. import service
from ..auth import AuthError, require_role, require_tenant
from ..config import get_settings
from ..grants import GrantError, verify_grant
from ..signers import get_grant_signer, grant_jwks
from ..store import runtime_approvals
from ..store.audit import insert_audit
from .deps import PrincipalDep
from .schemas import (
    AttestIn,
    GrantVerifyIn,
    RuntimeApprovalIn,
    RuntimeConsumeIn,
    RuntimeDecisionIn,
    SubjectType,
)

router = APIRouter()


@router.get("/v1/agents/{tenant}/{name}/resolve")
def resolve(
    request: Request,
    tenant: str,
    name: str,
    principal: PrincipalDep,
    env: str = Query(default="prod"),
    region: str = Query(default="default"),
    routing_key: str | None = Query(default=None),
    subject_type: SubjectType | None = Query(default=None),  # noqa: B008
    subject: str | None = Query(default=None, min_length=1, max_length=200),  # noqa: B008
    version: str | None = Query(default=None, min_length=1, max_length=50),  # noqa: B008
):
    require_role(principal, "runtime", "publisher")
    require_tenant(principal, tenant)
    if "token" in request.query_params:
        raise service.RegistryError(
            "a token is never accepted or stored; send the subject alias only",
            status=422,
            code="token_not_accepted",
        )
    if (subject is None) != (subject_type is None):
        raise service.RegistryError(
            "subject and subject_type must be sent together",
            status=422,
            code="subject_pair_incomplete",
        )
    return service.resolve(
        tenant=tenant,
        name=name,
        env=env,
        region=region,
        routing_key=routing_key,
        actor=principal.actor,
        subject_type=subject_type,
        subject=subject,
        requested_version=version,
    )


@router.post("/v1/agents/{tenant}/{name}/attest")
def attest(tenant: str, name: str, body: AttestIn, principal: PrincipalDep):
    require_role(principal, "runtime")
    require_tenant(principal, tenant)
    return service.attest(
        tenant=tenant,
        name=name,
        env=body.env,
        region=body.region,
        version=body.version,
        manifest_hash=body.manifest_hash,
        run_id=body.run_id,
        actor=principal.actor,
        outcome=body.outcome,
        attempt=body.attempt,
        error_code=body.error_code,
        cost_usd=body.cost_usd,
        subject_type=body.subject_type,
        subject=body.subject,
    )


@router.post("/v1/runtime-approvals", status_code=201)
def create_runtime_approval(body: RuntimeApprovalIn, principal: PrincipalDep):
    require_role(principal, "runtime", "publisher")
    require_tenant(principal, body.tenant)
    row = runtime_approvals.create(
        tenant=body.tenant,
        trace_id=body.trace_id,
        tool=body.tool,
        args_digest=body.args_digest,
        requested_by=body.requested_by,
        ttl_seconds=body.ttl_seconds,
    )
    insert_audit(
        actor=principal.actor,
        action="runtime_approval.request",
        object_type="runtime_approval",
        object_id=f"{body.tenant}/runtime_approval/{row['id']}",
        detail={
            "tenant": body.tenant,
            "trace_id": body.trace_id,
            "tool": body.tool,
            "args_digest": body.args_digest,
        },
    )
    return row


@router.get("/v1/runtime-approvals/{approval_id}")
def get_runtime_approval(approval_id: int, principal: PrincipalDep):
    require_role(principal, "runtime", "publisher", "security", "compliance")
    row = runtime_approvals.get(approval_id)
    if row is None:
        raise service.RegistryError(
            f"runtime approval {approval_id} does not exist",
            status=404,
            code="runtime_approval_not_found",
        )
    require_tenant(principal, row["tenant"])
    return row


@router.post("/v1/runtime-approvals/{approval_id}/decide")
def decide_runtime_approval(approval_id: int, body: RuntimeDecisionIn, principal: PrincipalDep):
    """İnsan onayı: pending + süresi dolmamış kaydı approve/deny yapar; ikinci karar 409."""
    require_role(principal, "publisher", "security", "compliance")
    row = runtime_approvals.get(approval_id)
    if row is None:
        raise service.RegistryError(
            f"runtime approval {approval_id} does not exist",
            status=404,
            code="runtime_approval_not_found",
        )
    require_tenant(principal, row["tenant"])
    decided = runtime_approvals.decide(
        approval_id=approval_id, actor=principal.actor, decision=body.decision, reason=body.reason
    )
    if decided is None:
        raise service.RegistryError(
            f"runtime approval {approval_id} is not pending or has expired",
            status=409,
            code="runtime_approval_not_pending",
        )
    insert_audit(
        actor=principal.actor,
        action=f"runtime_approval.{body.decision}",
        object_type="runtime_approval",
        object_id=f"{row['tenant']}/runtime_approval/{approval_id}",
        detail={
            "tenant": row["tenant"],
            "trace_id": row["trace_id"],
            "tool": row["tool"],
            "reason": body.reason,
        },
    )
    return decided


@router.post("/v1/runtime-approvals/{approval_id}/consume")
def consume_runtime_approval(approval_id: int, body: RuntimeConsumeIn, principal: PrincipalDep):
    """Tek kullanım: trace + araç + args_digest birebir eşleşir, approved kayıt consumed olur."""
    require_role(principal, "runtime")
    require_tenant(principal, body.tenant)
    row = runtime_approvals.consume(
        approval_id=approval_id,
        tenant=body.tenant,
        trace_id=body.trace_id,
        tool=body.tool,
        args_digest=body.args_digest,
    )
    if row is None:
        raise service.RegistryError(
            "runtime approval is not usable for this trace/tool/args",
            status=409,
            code="runtime_approval_not_usable",
        )
    insert_audit(
        actor=principal.actor,
        action="runtime_approval.consume",
        object_type="runtime_approval",
        object_id=f"{body.tenant}/runtime_approval/{approval_id}",
        detail={
            "tenant": body.tenant,
            "trace_id": body.trace_id,
            "tool": body.tool,
            "args_digest": body.args_digest,
        },
    )
    return row


@router.get("/v1/keys")
def keys(principal: PrincipalDep):
    """Grant public key'leri (JWKS); araçlar imzalama sırrı taşımadan doğrular."""
    require_role(principal, "runtime", "security")
    return grant_jwks(get_settings())


@router.post("/v1/grants/verify")
def verify_grant_endpoint(body: GrantVerifyIn, principal: PrincipalDep):
    """Araçlar imzalama anahtarını taşımadan grant'ı registry'ye doğrulatabilir."""
    require_role(principal, "runtime", "security")
    try:
        payload = verify_grant(body.token, get_grant_signer(get_settings()), audience=body.audience)
    except GrantError as exc:
        raise AuthError(str(exc), status=401, code="invalid_grant") from exc
    require_tenant(principal, payload["tenant"])
    return payload
