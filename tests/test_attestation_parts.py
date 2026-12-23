"""Duraklayıp devam eden koşu: aynı run_id, ayrı parçalar, raporlarda tek koşu."""

from __future__ import annotations

import pytest

from agent_registry import store
from agent_registry.db import connection, init_schema

from .test_attestation_outcome import _attest, _promoted


def _rows(run_id: str) -> list[dict]:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT attempt, outcome, cost_usd::float8 AS cost FROM runtime_attestation "
            "WHERE run_id = %s ORDER BY attempt",
            (run_id,),
        )
        return cur.fetchall()


def _pause_and_resume(runtime_client) -> None:
    for attempt, outcome, cost in ((1, "paused", 0.001), (2, "ok", 0.002)):
        response = _attest(runtime_client, "run-1", outcome=outcome, cost_usd=cost, attempt=attempt)
        assert response.json()["recorded"] is True


def test_two_parts_read_as_one_run(client, runtime_client):
    _promoted(client)
    _pause_and_resume(runtime_client)

    assert [(r["attempt"], r["outcome"]) for r in _rows("run-1")] == [(1, "paused"), (2, "ok")]

    total = store.spend_total(tenant="denizbank")
    assert (total["runs"], total["unpriced_runs"]) == (1, 0)
    assert total["cost_usd"] == pytest.approx(0.003)
    (row,) = store.spend_rows(tenant="denizbank")
    assert (row["runs"], row["errors"], row["aborted"]) == (1, 0, 0)
    assert store.attestation_outcomes("denizbank") == {"ok": 1}
    assert store.coverage_snapshot("denizbank")["attestations"] == 1

    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT detail->>'run_id' AS run_id, detail->>'attempt' AS attempt "
            "FROM audit_event WHERE action = 'version.attest' ORDER BY id"
        )
        assert [(r["run_id"], r["attempt"]) for r in cur.fetchall()] == [
            ("run-1", "1"),
            ("run-1", "2"),
        ]


def test_a_run_that_still_waits_counts_as_paused(client, runtime_client):
    _promoted(client)
    assert _attest(runtime_client, "run-1", outcome="paused").status_code == 200

    assert store.attestation_outcomes("denizbank") == {"paused": 1}


def test_a_repeated_part_and_an_old_client_change_nothing(client, runtime_client):
    _promoted(client)
    _pause_and_resume(runtime_client)

    assert _attest(runtime_client, "run-1", attempt=2).json()["recorded"] is False
    assert _attest(runtime_client, "run-1").json()["recorded"] is False

    assert _attest(runtime_client, "run-old", outcome="ok").json()["recorded"] is True
    assert _attest(runtime_client, "run-old", outcome="ok").json()["recorded"] is False
    assert [r["attempt"] for r in _rows("run-old")] == [1]


def test_another_agent_cannot_add_a_part_to_a_run(client, runtime_client):
    _promoted(client)
    _pause_and_resume(runtime_client)
    with connection() as conn:
        other = conn.execute(
            "INSERT INTO agent (name, tenant, owner_team, purpose) "
            "VALUES ('other', 'denizbank', 'x', 'y') RETURNING id"
        ).fetchone()["id"]
        first = conn.execute("SELECT version_id FROM runtime_attestation LIMIT 1").fetchone()

    row = store.insert_attestation(
        agent_id=other,
        version_id=first["version_id"],
        tenant="denizbank",
        env="prod",
        region="default",
        manifest_hash="h",
        run_id="run-1",
        reported_by="t",
        attempt=3,
    )

    assert row is None
    assert len(_rows("run-1")) == 2


def test_part_number_starts_at_one(client, runtime_client):
    _promoted(client)

    assert _attest(runtime_client, "run-1", attempt=0).status_code == 422


def test_an_existing_database_is_migrated_and_reapplying_keeps_paused_rows(client, runtime_client):
    _promoted(client)
    assert _attest(runtime_client, "run-old", outcome="ok").status_code == 200
    # 030 ve 'paused' öncesi şema; defterde de öyle görünür.
    with connection() as conn:
        conn.execute("ALTER TABLE runtime_attestation DROP COLUMN attempt")
        conn.execute(
            "ALTER TABLE runtime_attestation "
            "ADD CONSTRAINT runtime_attestation_run_uniq UNIQUE (run_id), "
            "DROP CONSTRAINT runtime_attestation_outcome_check, "
            "ADD CONSTRAINT runtime_attestation_outcome_check "
            "CHECK (outcome IN ('ok', 'error', 'aborted', 'unknown'))"
        )
        conn.execute("DELETE FROM schema_migration WHERE filename = '030_attestation_attempt.sql'")
        conn.execute(
            "UPDATE schema_migration SET checksum = 'old' "
            "WHERE filename = '014_attestation_outcome.sql'"
        )

    init_schema()

    assert [r["attempt"] for r in _rows("run-old")] == [1]
    _pause_and_resume(runtime_client)

    with connection() as conn:
        conn.execute("UPDATE schema_migration SET checksum = 'old'")
    init_schema()

    assert len(_rows("run-1")) == 2
