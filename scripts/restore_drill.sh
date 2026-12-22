#!/usr/bin/env bash
# Restore drill: dump one PostgreSQL container, restore into a second one, prove the registry
# serves the same signed version from it, and print the measured times. Synthetic data only.
#
#   IMAGE=agent-registry:ci AUDIT_ROWS=100000 scripts/restore_drill.sh
set -euo pipefail

IMAGE=${IMAGE:-agent-registry:ci}
AUDIT_ROWS=${AUDIT_ROWS:-100000}
PG=postgres:16-alpine
P=agent-registry-drill
ROOT=$(cd "$(dirname "$0")/.." && pwd)
URL() { echo "postgresql://postgres:drill@$P-$1:5432/postgres"; }
KEYS='{"pub":{"actor":"ci","roles":["publisher"],"tenants":["acme"]}}'
DUMP=$(mktemp)

cleanup() {
  docker rm -f "$P-source" "$P-target" "$P-app" >/dev/null 2>&1 || true
  docker network rm "$P" >/dev/null 2>&1 || true
  rm -f "$DUMP"
}
trap cleanup EXIT
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.2f", b - a }'; }

start_db() {
  docker run -d --name "$P-$1" --network "$P" --memory 512m -e POSTGRES_PASSWORD=drill "$PG" >/dev/null
  until docker exec "$P-$1" pg_isready -q -h 127.0.0.1 -U postgres; do sleep 0.5; done
}
registry() { # db, then the command
  local db=$1
  shift
  docker run --rm --network "$P" --memory 512m -e DATABASE_URL="$(URL "$db")" \
    -e REGISTRY_SIGNING_KEY=drill -e REGISTRY_API_KEYS="$KEYS" "$IMAGE" "$@"
}
serve() { # db; the app container answers on 127.0.0.1:8100 inside itself
  docker rm -f "$P-app" >/dev/null 2>&1 || true
  docker run -d --name "$P-app" --network "$P" --memory 512m -e DATABASE_URL="$(URL "$1")" \
    -e REGISTRY_SIGNING_KEY=drill -e REGISTRY_API_KEYS="$KEYS" "$IMAGE" >/dev/null
  until api GET /readyz >/dev/null 2>&1; do sleep 0.5; done
}
api() { # method path [json]
  docker exec -i "$P-app" python -c '
import sys, urllib.request
method, path = sys.argv[1], sys.argv[2]
data = sys.stdin.buffer.read() or None
request = urllib.request.Request("http://127.0.0.1:8100" + path, data=data, method=method,
    headers={"Authorization": "Bearer pub", "Content-Type": "application/json"})
print(urllib.request.urlopen(request).read().decode())
' "$1" "$2" <<<"${3:-}"
}
field() { python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
fingerprint() { # db: row counts and a digest of the audit ledger
  docker exec "$P-$1" psql -U postgres -tAc "
    SELECT (SELECT count(*) FROM agent), (SELECT count(*) FROM agent_version),
           (SELECT count(*) FROM deployment), (SELECT count(*) FROM audit_event),
           (SELECT md5(string_agg(md5(a::text), '' ORDER BY id)) FROM audit_event a)"
}

docker network create "$P" >/dev/null
start_db source
registry source docket init-db >/dev/null
serve source
BASE=/v1/agents/acme/claim-triage
api POST /v1/agents '{"name":"claim-triage","tenant":"acme","owner_team":"hasar-operasyon","purpose":"Synthetic agent for the restore drill"}' >/dev/null
MANIFEST=$(docker run --rm -i "$IMAGE" python -c 'import json,sys,yaml; print(json.dumps({"manifest": yaml.safe_load(sys.stdin) | {"tenant": "acme"}}))' <"$ROOT/examples/claim-triage.manifest.yaml")
api POST "$BASE/versions" "$MANIFEST" >/dev/null
api POST "$BASE/versions/2.3.1:validate" "$(cat "$ROOT/examples/claim-triage.eval.json")" >/dev/null
api POST "$BASE/versions/2.3.1:promote" '{"env":"prod"}' >/dev/null
docker exec "$P-source" psql -U postgres -qc "
  INSERT INTO audit_event (actor, action, object_type, object_id, detail)
  SELECT 'drill', 'version.resolve', 'version', 'acme/claim-triage@2.3.1',
         jsonb_build_object('env', 'prod', 'n', n)
    FROM generate_series(1, $AUDIT_ROWS) n"
before=$(fingerprint source)
hash_before=$(api GET "$BASE/resolve" | field manifest_hash)
before=$(fingerprint source) # the resolve above is audited too

t0=$(now)
docker exec "$P-source" pg_dump -U postgres -Fc postgres >"$DUMP"
dump_s=$(since "$t0")
docker rm -f "$P-app" "$P-source" >/dev/null # the source is gone: restore from the dump alone

t1=$(now)
start_db target
docker exec -i "$P-target" pg_restore -U postgres -d postgres --exit-on-error <"$DUMP"
restore_s=$(since "$t1")
after=$(fingerprint target)
[ "$before" = "$after" ] || { echo "MISMATCH: $before != $after" >&2; exit 1; }
registry target docket doctor >/dev/null
serve target
hash_after=$(api GET "$BASE/resolve" | field manifest_hash)
[ "$hash_before" = "$hash_after" ] || { echo "MISMATCH: manifest hash" >&2; exit 1; }
total_s=$(since "$t1")

echo "rows (agent|version|deployment|audit|audit md5): $after"
echo "dump size: $(du -h "$DUMP" | cut -f1)"
echo "dump: ${dump_s}s, restore into an empty server: ${restore_s}s, until resolve answers: ${total_s}s"
echo "restore drill OK"
