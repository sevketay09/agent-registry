from __future__ import annotations

from .conftest import API_KEYS


def _h(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}", "X-API-Key": key}


def test_runtime_approval_single_use_and_deny(client):
    pub = _h("pub-denizbank")
    sec = _h("sec-global")
    run = _h("runtime-denizbank")
    body = {
        "tenant": "denizbank",
        "trace_id": "tkp_ra_1",
        "tool": "card.taksitlendir",
        "args_digest": "sha256:" + "a" * 64,
        "requested_by": "ayse",
    }
    created = client.post("/v1/runtime-approvals", json=body, headers=pub)
    assert created.status_code == 201, created.text
    aid = created.json()["id"]
    assert created.json()["state"] == "pending"
    assert (
        client.post(
            f"/v1/runtime-approvals/{aid}/consume",
            json={k: body[k] for k in ("tenant", "trace_id", "tool", "args_digest")},
            headers=run,
        ).status_code
        == 409
    )
    decided = client.post(
        f"/v1/runtime-approvals/{aid}/decide", json={"decision": "approve"}, headers=sec
    )
    assert decided.status_code == 200 and decided.json()["state"] == "approved"
    assert decided.json()["decided_by"] == "security-bot"
    assert (
        client.post(
            f"/v1/runtime-approvals/{aid}/decide", json={"decision": "deny"}, headers=sec
        ).status_code
        == 409
    )
    wrong = {**body, "args_digest": "sha256:" + "b" * 64}
    assert (
        client.post(
            f"/v1/runtime-approvals/{aid}/consume",
            json={k: wrong[k] for k in ("tenant", "trace_id", "tool", "args_digest")},
            headers=run,
        ).status_code
        == 409
    )
    ok = client.post(
        f"/v1/runtime-approvals/{aid}/consume",
        json={k: body[k] for k in ("tenant", "trace_id", "tool", "args_digest")},
        headers=run,
    )
    assert ok.status_code == 200 and ok.json()["state"] == "consumed"
    assert (
        client.post(
            f"/v1/runtime-approvals/{aid}/consume",
            json={k: body[k] for k in ("tenant", "trace_id", "tool", "args_digest")},
            headers=run,
        ).status_code
        == 409
    )

    denied = client.post(
        "/v1/runtime-approvals", json={**body, "trace_id": "tkp_ra_2"}, headers=pub
    ).json()
    assert (
        client.post(
            f"/v1/runtime-approvals/{denied['id']}/decide",
            json={"decision": "deny", "reason": "rizam yok"},
            headers=sec,
        ).json()["state"]
        == "denied"
    )
    assert (
        client.post(
            f"/v1/runtime-approvals/{denied['id']}/consume",
            json={
                **{k: body[k] for k in ("tenant", "tool", "args_digest")},
                "trace_id": "tkp_ra_2",
            },
            headers=run,
        ).status_code
        == 409
    )
    assert API_KEYS["runtime-denizbank"]["roles"] == ["runtime"]
