"""Kapsamlı dondurma: tek araç, tek model ya da yazma erişimi; ajanın kalanı çalışır."""

from functools import partial

from docket.revocation import RevocationCache

from agent_registry import store

from .conftest import RUNTIME, SECURITY
from .test_freeze import BASE, _promoted, _unfreeze

TOOL = {
    "tenant": "denizbank",
    "name": "claim-triage",
    "scope_type": "tool",
    "scope_value": "claim_read",
    "reason": "tool misbehaves",
}


def _freeze(client, **body):
    return client.post("/v1/freezes", json={**TOOL, **body}, headers=SECURITY)


def _lift(client, approver=SECURITY, **body):
    asked = client.post("/v1/freezes:request-unfreeze", json={**TOOL, **body})
    assert asked.status_code == 200, asked.text
    return client.post(
        "/v1/freezes:unfreeze",
        params={"tenant": "denizbank", "request_id": asked.json()["request_id"]},
        headers=approver,
    )


def _old_client_view(changes: list[dict]) -> set[str]:
    """Kapsam bilmeyen SDK'nın yaptığı: her satır bütün ajanı dondurur ya da çözer."""
    frozen: set[str] = set()
    for change in changes:
        key = f"{change['tenant']}/{change['name']}"
        frozen.add(key) if change["frozen"] else frozen.discard(key)
    return frozen


def test_a_frozen_tool_is_not_a_frozen_agent(client):
    _promoted(client)
    frozen = _freeze(client)
    assert frozen.status_code == 200, frozen.text

    assert client.get(f"{BASE}/resolve").status_code == 200
    assert client.get("/v1/frozen").json()["count"] == 0
    everything = client.get("/v1/revocations?scopes=all").json()
    (row,) = everything["changes"]
    assert (row["tenant"], row["name"], row["frozen"]) == ("denizbank", "claim-triage", True)
    assert (row["scope_type"], row["scope_value"]) == ("tool", "claim_read")
    assert everything["cursor"] == row["id"]


def test_an_old_client_never_sees_a_scoped_row(client):
    _promoted(client)
    client.post(f"{BASE}:freeze", json={"reason": "whole agent"}, headers=SECURITY)
    _freeze(client)
    assert _lift(client).status_code == 200

    old = client.get("/v1/revocations?since=0").json()
    # Araç dondurması çözülürken bütün ajanın dondurması eski istemcide kalkmamalı.
    assert _old_client_view(old["changes"]) == {"denizbank/claim-triage"}
    assert set(old["changes"][0]) == {"id", "tenant", "name", "frozen", "reason", "actor", "ts"}
    assert old["cursor"] == store.max_revocation_id()
    assert client.get(f"{BASE}/resolve").status_code == 423

    page = client.get("/v1/revocations?since=0&limit=1&scopes=all").json()
    assert page["cursor"] == old["cursor"]
    assert len(page["changes"]) == 1


def test_lifting_an_agent_freeze_leaves_the_tool_frozen(client):
    _promoted(client)
    _freeze(client)
    client.post(f"{BASE}:freeze", json={"reason": "whole agent"}, headers=SECURITY)
    assert _unfreeze(client).status_code == 200

    assert client.get(f"{BASE}/resolve").status_code == 200
    again = _freeze(client)
    assert (again.status_code, again.json()["error"]) == (409, "already_frozen")


def test_lifting_needs_two_people(client, security_client):
    _promoted(client)
    _freeze(client)

    asked = security_client.post("/v1/freezes:request-unfreeze", json=TOOL)
    rid = asked.json()["request_id"]
    params = {"tenant": "denizbank", "request_id": rid}
    own = security_client.post("/v1/freezes:unfreeze", params=params)
    assert (own.status_code, own.json()["error"]) == (409, "self_approval")
    alone = security_client.post("/v1/freezes:unfreeze", params={"tenant": "denizbank"})
    assert (alone.status_code, alone.json()["error"]) == (409, "second_approver_required")
    assert client.post("/v1/freezes:unfreeze", params=params).status_code == 403


def test_a_scoped_request_cannot_lift_an_agent_freeze(client):
    _promoted(client)
    client.post(f"{BASE}:freeze", json={"reason": "whole agent"}, headers=SECURITY)
    _freeze(client)
    rid = client.post("/v1/freezes:request-unfreeze", json=TOOL).json()["request_id"]

    crossed = client.post(f"{BASE}:unfreeze", params={"request_id": rid}, headers=SECURITY)

    assert crossed.status_code == 404
    assert client.get(f"{BASE}/resolve").status_code == 423


def test_a_tenant_wide_write_freeze_is_for_security_only(client):
    _promoted(client)
    body = {
        "tenant": "denizbank",
        "name": "*",
        "scope_type": "write",
        "reason": "stop writing",
    }
    assert client.post("/v1/freezes", json=body).status_code == 403
    assert client.post("/v1/freezes", json=body, headers=SECURITY).status_code == 200
    assert client.post("/v1/freezes:request-unfreeze", json=body).status_code == 403

    (row,) = client.get("/v1/revocations?scopes=all").json()["changes"]
    assert (row["name"], row["scope_type"], row["scope_value"]) == ("*", "write", None)
    assert client.get(f"{BASE}/resolve").status_code == 200


def test_bad_scoped_freezes_are_refused(client):
    _promoted(client)
    for body in (
        {"scope_type": "agent", "scope_value": None},
        {"scope_type": "tool", "scope_value": None},
        {"scope_type": "model", "scope_value": ""},
        {"scope_type": "write", "scope_value": "claim_read"},
    ):
        assert _freeze(client, **body).status_code == 422, body
    assert _freeze(client, name="ghost").status_code == 404
    assert client.post("/v1/freezes", json=TOOL, headers=RUNTIME).status_code == 403
    assert client.get("/v1/revocations?scopes=some").status_code == 422
    assert client.get("/v1/revocations?scopes=all").json()["changes"] == []


def test_the_scope_aware_sdk_refuses_only_what_is_frozen(client):
    """Sözleşme iki uçtan: SDK'nın önbelleği bu uca karşı koşar."""
    _promoted(client)
    _freeze(client)

    def fetch(url: str, api_key: str, timeout: float) -> dict:
        return client.get(url.removeprefix("http://registry"), headers=RUNTIME).json()

    cache = RevocationCache(
        base_url="http://registry", api_key="x", ttl_seconds=0.0, max_stale_seconds=60, fetch=fetch
    )
    check = partial(cache.check_tool, "denizbank", "claim-triage")
    assert check("claim_read", "read") is not None
    assert check("policy_lookup", "read") is None
    assert check("branch_assign", "write") is None

    assert _freeze(client, name="*", scope_type="write", scope_value=None).status_code == 200
    assert check("policy_lookup", "read") is None
    assert check("branch_assign", "write") is not None
    assert cache.is_frozen("denizbank", "claim-triage") is False

    assert _lift(client).status_code == 200
    assert check("claim_read", "read") is None
