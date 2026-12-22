"""Ajan sürümleri ve bağımlılıkları."""

from psycopg.types.json import Jsonb

from ..db import connection
from .common import _one


def insert_version(
    *,
    agent_id: int,
    semver: str,
    manifest_json: dict,
    manifest_hash: str,
    git_commit: str | None,
    eval_suite: str | None,
    created_by: str,
) -> dict:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO agent_version
                 (agent_id, semver, manifest_json, manifest_hash, git_commit,
                  eval_suite, created_by)
               VALUES (%s, %s, %s, %s, %s, %s, %s)
               RETURNING id, agent_id, semver, state, manifest_hash, created_at""",
            (
                agent_id,
                semver,
                Jsonb(manifest_json),
                manifest_hash,
                git_commit,
                eval_suite,
                created_by,
            ),
        )
        return cur.fetchone()


def get_version(agent_id: int, semver: str) -> dict | None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM agent_version WHERE agent_id = %s AND semver = %s",
            (agent_id, semver),
        )
        return _one(cur)


def list_versions(agent_id: int) -> list[dict]:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT id, semver, state, manifest_json, manifest_hash, eval_result,
                      eval_suite, eval_artifact, created_at, git_commit
                 FROM agent_version
                WHERE agent_id = %s
                ORDER BY created_at, id""",
            (agent_id,),
        )
        return cur.fetchall()


def get_active_version(agent_id: int) -> dict | None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM agent_version WHERE agent_id = %s AND state = 'active'",
            (agent_id,),
        )
        return _one(cur)


def set_state(version_id: int, state: str) -> None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute("UPDATE agent_version SET state = %s WHERE id = %s", (state, version_id))


def set_eval_result(
    version_id: int, eval_result: dict, suite: str, artifact: str | None = None
) -> None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE agent_version "
            "SET eval_result = %s, eval_suite = %s, eval_artifact = COALESCE(%s, eval_artifact) "
            "WHERE id = %s",
            (Jsonb(eval_result), suite, artifact, version_id),
        )


def referenced_artifacts() -> set[str]:
    """Herhangi bir sürümün işaret ettiği artefakt anahtarları."""
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT DISTINCT eval_artifact FROM agent_version WHERE eval_artifact IS NOT NULL"
        )
        return {row["eval_artifact"] for row in cur.fetchall()}


def insert_dependencies(version_id: int, deps: list[tuple[str, str]]) -> None:
    if not deps:
        return
    with connection() as conn, conn.cursor() as cur:
        cur.executemany(
            """INSERT INTO dependency (version_id, kind, ref)
               VALUES (%s, %s, %s) ON CONFLICT DO NOTHING""",
            [(version_id, kind, ref) for kind, ref in deps],
        )


def set_carried_eval(version_id: int, subject_hash: str, eval_hash: str) -> None:
    with connection() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE agent_version SET eval_subject_hash = %s, carried_eval_hash = %s WHERE id = %s",
            (subject_hash, eval_hash, version_id),
        )
