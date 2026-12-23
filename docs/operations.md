# Operations

Running docket in production: upgrades, backups, retention, the things that break at 03:00, and the
command that fixes each. Nothing here is aspirational — every command exists in the CLI shipped by
this repository.

## The shape of a deployment

```
ingress ──► docket serve (1..N, stateless) ──► Postgres 16 (single writer)
                    │
                    └──► artifact store (filesystem or S3) for eval evidence
```

The service is stateless: no local disk state, no in-process cache worth losing. Scaling it is
replicas; scaling the database is not covered here, because the audit ledger assumes one writer.

The image is published to GHCR on every version tag (`publish-image.yml`):
`ghcr.io/ilkerhalil/agent-registry:<version>` and `:latest`. `Dockerfile` pins the SDK to
`refs/tags/v0.2.0` by default, so rebuilding the same tag yields the same client code; pass
`--build-arg SDK_REF=...` to test another SDK ref.

## Migrations

`docket init-db` applies every file in `sql/` in name order and records the sha256 of each in the
`schema_migration` ledger. Two consequences worth knowing:

- **An edited migration file is refused, not re-applied.** The checksum will not match the ledger and
  `init-db` fails loudly. This is why migrations are append-only: `019_*.sql`, never a change to
  `017_*.sql`.
- **`docket doctor` tells you if a migration never ran** before a deploy, instead of a 500 at the first
  request.

Upgrade order, when a release touches more than one package:

1. `docket-server` (schema first — new columns are additive, old clients keep working)
2. `docket-sdk` in the runtimes
3. `docket-runner` / `docket-evalkit`

### Upgrading a live catalogue to 0.6.0

`022_mcp_federation.sql` widens the `mcp_server.status` check to allow `pending` and adds
`source`, `source_url` and `imported_at`. It is additive and safe on a populated table; `init-db` on
an existing database is idempotent (verified: a second run reports `schema applied` and changes
nothing). Rows that existed before the upgrade keep `approved`/`revoked` and get `source = NULL` —
"registered by hand" is the honest reading of that NULL, so do not backfill it with a guess.

After the upgrade, `docket doctor` is the check that the constraint and the columns landed before the
API starts writing `pending` rows into them.

### Upgrading to 0.7.x

`023_agent_manifest.sql` adds one table (`agent_manifest_export`) for signed exports; it is additive
and `init-db` is idempotent. The export endpoint needs an Ed25519 key file — generate it once with
`docket keygen --out ~/.docket/agent-manifest.key` and point `AGENT_MANIFEST_KEY` at it. Without a key
the endpoint answers `503 agent_manifest_key_missing` rather than minting one per request; nothing
else changes. Keep the key out of the image and the repository: it is a second secret next to
`REGISTRY_SIGNING_KEY`, and losing it only means old manifests cannot be re-signed (they still
verify against the public key you published).

Webhook delivery refuses link-local targets (`169.254.0.0/16`, `fe80::/10`) and HTTP redirects by
default; if you really deliver to a link-local receiver, set `WEBHOOK_ALLOW_LINK_LOCAL=true`.

Rolling back one minor version behind is supported by additive migrations. Rolling back *across* a
destructive migration is not — avoid destructive migrations, or take a dump first.

```bash
pg_dump "$DATABASE_URL" -Fc -f docket-$(date -u +%Y%m%dT%H%M).dump
uv run docket init-db
uv run docket doctor
```

### Upgrading past migration 033 (audit leaf version) and 031 (freeze scopes)

- Both are additive. Older instances keep writing audit rows while the new ones roll out; those rows
  keep the old leaf calculation and every historic root stays valid.
- During the overlap, and after a rollback to an older release, the old instances' `/v1/transparency/*`
  endpoints answer with an error once a new row is in the tree. They cannot corrupt it: the database
  refuses their leaf for a new row. Other endpoints work.
- Create no scoped freeze until every instance is upgraded. An older instance serves scoped rows on
  `/v1/revocations` as if they concerned the whole agent, so lifting a tool freeze would read as
  lifting an agent freeze. Before a rollback, lift scoped freezes and check that no lifted scope
  belongs to an agent that is frozen as a whole.

## Eval evidence keys (Ed25519)

`EVAL_PUBLIC_KEYS_DIR` holds `<kid>.pub` files (`docket keys generate --kid eval-2026 --dir ./keys`
makes the pair). The private key stays in CI:
`docket-evalkit run … --sign-ed25519-key eval-2026.key --sign-kid eval-2026`. With the directory set
the registry accepts only Ed25519 evidence from those keys, holds no eval secret, and refuses to
start verifying if one of them is also a grant/manifest key. Unset, evidence is HMAC as before
(`EVAL_SIGNING_KEY`, else the manifest signer). Rotate by adding the new `.pub`, switching CI, and
keeping the old `.pub` as long as versions signed with it can still be promoted; removing it revokes
them. An empty directory fails closed (503).

## Backups

The database is the whole system; the artifact store holds the eval bodies their hashes point at.

- **Postgres:** `pg_dump -Fc` nightly plus WAL archiving if you want point-in-time recovery. Test a
  restore into a scratch database monthly — an untested dump is a rumour.
- **Artifacts:** versioned bucket with object lock if your provider offers it. Losing an artifact makes
  the corresponding eval evidence unreadable, which makes a past promotion unexplainable.
- **Restore drill:** `scripts/restore_drill.sh` dumps one PostgreSQL container, restores into a
  second one, compares row counts and the audit ledger, and prints the measured time. Measured on a
  developer laptop with 100 005 audit rows (644 KB dump), schema up to migration 033: dump 0.4 s,
  restore into an empty server 6.0 s, 12.1 s until `resolve` answered (an idle machine has done it
  in 2.2 s and 5.2 s on an earlier schema). Measure again with production volume.
- **Keys:** the signing key is not in the backup on purpose. Losing it means re-signing resolves, not
  restoring from a dump. Keep it in the secret manager, with a documented rotation.

## Retention

Three different kinds of data, three different rules:

| Data | Growth | Command |
|---|---|---|
| `audit_event` | Every state change, forever, append-only | `docket archive-audit --before <ts> --out audit.jsonl` → ship it; deleting rows is your compliance decision, not the tool's |
| `decision` (refusals) | Every 4xx, diagnostic only | `docket decisions prune --keep-days 90` |
| Eval artifacts | One per validation | `docket gc-artifacts` — removes bodies no version refers to |

`decision` records are deliberately prunable: they answer "why was this refused" for the last weeks,
not for a compliance window. The audit ledger is the opposite: it is the record you keep.

Webhook outbox rows are delivered and marked; `docket deliver-webhooks` is safe to run from cron and
retries with backoff. `docket expire-approvals` rejects pending promotions whose approval window
passed — run it before you look at `docket report`, or the report will look healthier than reality.

## Signed audit archive

`docket archive-audit` exports audit rows and, beside them, a manifest that ties the file to the
ledger:

```bash
docket archive-audit --before "$(date -u +%FT%TZ)" --out /var/archive/audit.jsonl
docket verify-archive /var/archive/audit.jsonl          # exit 0 = ok, 2 = mismatch
```

`audit.manifest.json` (same stem as the JSONL) carries `created_at`, `before`, `file`,
`file_sha256`, `line_count`, `last_audit_id`, and the signed root returned by
`/v1/transparency/root` at that moment — `{tree_size, root_hash, signed_at, signature}`. The proof
is: *this file had N rows, ending at audit id M, when the ledger's signed root was R.*
`verify-archive` recomputes the file digest, checks the manifest names this file, counts rows, checks
the last audit id, requires `root.tree_size >= line_count`, and verifies the root signature with the
registry's signing key — any edit to the JSONL or to the manifest's root fails with exit 2. With
`--json` it prints `{file, manifest, line_count, last_audit_id, tree_size, root_hash, complete}`;
`complete` is true when the archive is the whole ledger (`tree_size == line_count`).

Format `docket-audit-archive/2` also carries the leaf hashes of the tree up to the last archived row
and a consistency proof, so `verify-archive` recomputes every row's leaf (with `detail` for rows
written after migration 033) and checks it against the signed root, partial archives included.
`--json` adds `content_verified` and `unsealed_rows`. `content_verified` is `false`, with a warning,
for a `/1` archive (those still verify, but only file digest and root signature) and for old rows
that never entered the tree. The manifest is not signed as a whole, so someone who can rewrite both
files can turn a `/2` archive into a `/1` one: treat `content_verified: false` on a new archive as
tampering. WORM delivery, retention and
the schedule are operational; the manifest changes on every run (`signed_at`), so archive once per
period and keep the manifest next to the JSONL. Verify on read, not only on write.

## What to alert on

The metrics endpoint (`GET /metrics`, security role) exposes request counts, latencies and the state
counts the gates use. The five alerts worth paging on:

1. **`resolve` failing.** It sits in every agent's start-up path. A sustained 5xx means agents are
   starting from cache and will start failing when the cache expires.
2. **Stale active deployments.** A version active in prod whose promotion is older than the last three
   manifest changes: the registry is being read, not obeyed.
3. **Freeze not enforced.** `agent_frozen` decisions with no corresponding 423s in the runtime logs.
4. **Audit export lag.** If the JSONL archive has not advanced in 24 h, the transparency chain exists
   only on one host.
5. **Schema drift.** Any `tool.schema_drift` audit event, or `drift: true` on `GET /v1/catalogs/tools`.
   A runtime read a tool whose schema no longer matches the approved hash — the agent is still calling
   it, because the lock it enforces is an older copy of the same approval. This is not a metric to
   watch drift on; one event is the incident.

`docket report` prints the same counters as JSON for a scheduler to check:

```bash
$ uv run docket report | jq '{agents, versions, deployments, stale_active, blocked}'
{
  "agents": 2,
  "versions": {"draft": 1, "active": 2, "deprecated": 6},
  "deployments": {"prod": 2},
  "stale_active": 0,
  "blocked": 0
}
```

## When the drift alert fires

The event carries both hashes, the tool, the server and the fingerprint of the runtime that saw it.

1. `GET /v1/catalogs/tools/{name}/observations` — who reported it, when, from which server.
2. Diff the two schemas *at the MCP server*. If the change is not in a PR you reviewed, treat the server
   as compromised: `DELETE /v1/catalogs/servers/{name}` (security role), then freeze the agents whose
   `tools` include it — `POST /v1/agents/{tenant}/{agent}/freeze`. The revocation also fails check 7 for
   the next promotion, but it does not stop a version already running; the freeze does.
3. If the change is legitimate, approve the new hash (`PUT /v1/catalogs/tools/{name}` with
   `required_scopes`), then let the runtimes re-write their locks; the next observation clears the flag.
4. Nothing un-drifts by itself. The flag lives on the last observation, so a lock write that never
   happens leaves it red — which is the honest state.

## Emergency procedures

**Stop one agent now** (new runs refuse immediately, running ones stop within the cache TTL):

```bash
uv run docket freeze acme/claim-triage --reason "prompt injection in the wild"
uv run docket frozen                       # confirm; `*` in the agent column = tenant-wide
curl -s "$REG/v1/agents/acme/claim-triage/resolve" -H "Authorization: Bearer $RT" | jq -r .error
# agent_frozen
uv run docket unfreeze acme/claim-triage --request   # owner team asks
uv run docket unfreeze acme/claim-triage --request-id 1   # security confirms (two actors)
```

**Stop one tool, one model or all writes**, leaving the agent running. `scope_type` is `tool`,
`model` or `write` (tools whose catalogue kind is `write` or `egress`); `name` `*` means every agent
of the tenant (security only). `resolve` is not affected: the SDK or gateway enforces the scope, and
a client that does not read `?scopes=all` ignores it, so freeze the whole agent if unsure.

```bash
curl -s -X POST "$REG/v1/freezes" -H "Authorization: Bearer $SEC" -H 'content-type: application/json' \
  -d '{"tenant":"acme","name":"claim-triage","scope_type":"tool","scope_value":"claim_read","reason":"bad output"}'
# lifting: the same body without "reason" requests, a second person (security) confirms
curl -s -X POST "$REG/v1/freezes:request-unfreeze" -H "Authorization: Bearer $PUB" -H 'content-type: application/json' \
  -d '{"tenant":"acme","name":"claim-triage","scope_type":"tool","scope_value":"claim_read"}'
curl -s -X POST "$REG/v1/freezes:unfreeze?tenant=acme&request_id=1" -H "Authorization: Bearer $SEC"
```

**Stop a whole tenant** — same switch, one event, `423 tenant_frozen` for every agent in it:

```bash
uv run docket freeze --tenant acme --reason "credential leak"
uv run docket unfreeze --tenant acme       # lifting this does not lift an agent-level freeze
```

**A version is bad in production.** Promote the previous one; do not edit anything:

```bash
curl -s -X POST "$REG/v1/agents/acme/claim-triage/versions/2.3.0:rollback" \
  -H "Authorization: Bearer $PUB" -H 'content-type: application/json' -d '{"env":"prod"}' | jq .
```

The rollback is a promotion, and it does **not** move the deployment back to `2.3.0`. It opens a new
version from the old manifest — the response says so (`{"rolled_back_from": "1.0.4526", "semver":
"1.0.8931", "replaced": "1.0.8930"}`) — re-runs the gate on it, and promotes that. Nothing is edited
and no history is rewritten, so the version list still shows what shipped and when. If the old
manifest no longer passes (a catalog changed), the rollback is refused — which is the system telling
you the situation is worse than "deploy the old one".

**A key leaked.** Add a new kid, make it active, keep the old one only for verification, then remove
it after the longest manifest lifetime has passed:

```bash
REGISTRY_SIGNING_KEYS='{"k1":"old-secret","k2":"new-secret"}' \
REGISTRY_SIGNING_KEY_ID=k2 uv run docket serve
```

Every runtime must be restarted to pick up the new configuration; the old signatures keep verifying
in the meantime because verification uses the whole key map.

## Routine maintenance (a cron file, not a runbook)

```cron
*/5  * * * *  docket deliver-webhooks
0    * * * *  docket expire-approvals
30   3 * * *  docket archive-audit --before "$(date -u -d yesterday +\%FT\%TZ)" --out /backups/audit-$(date -u +\%F).jsonl
0    4 * * *  docket gc-artifacts
0    5 * * *  docket decisions prune --keep-days 90
0    6 * * *  pg_dump "$DATABASE_URL" -Fc -f /backups/docket-$(date +\%F).dump
15   6 * * *  docket doctor || notify-oncall
```

`docket doctor` in cron is the cheapest early warning you will get: it fails on a missing signing key,
an unapplied migration, an expired pending approval or a freeze somebody forgot about.

## Runbooks that should exist but are not code

- **Registry down for more than the manifest TTL.** Agents stop starting. Decide the fallback *before*
  this happens: either a longer TTL for critical agents, or a documented decision to stop.
- **Database restore.** Restoring loses the audit events written after the dump; the export archive is
  the record that survives.
- **Post-incident export.** `GET /v1/export/audit?tenant=&since=&until=` gives JSONL for exactly the
  window; attach it to the incident, not to a dashboard screenshot.

## Feeding the catalogue from outside

```bash
# what would change, without writing
docket import-mcp --from-registry https://registry.modelcontextprotocol.io --tenant acme --dry-run

# import (everything lands as `pending`)
docket import-mcp --from-registry https://registry.modelcontextprotocol.io --tenant acme

# approve one, now its tools can promote
curl -X PUT $REGISTRY/v1/catalogs/servers/io.github.example%2Fdocs \
  -H "authorization: Bearer $PUBLISHER_KEY" -H "content-type: application/json" \
  -d '{"transport":"stdio","endpoint":"npm:@example/docs-mcp"}'
```

An import that never gets approved is visible, not harmless: the gate reports
`which is pending approval` for every manifest that uses its tools. See
[federation.md](federation.md) for the mapping and the limits.

## Handing the grant to a gateway

```bash
curl "$REGISTRY/v1/agents/acme/support-bot/versions/1.4.0/policy?format=cedar&env=prod" \
  -H "authorization: Bearer $PUBLISHER_KEY" | jq -r .policy > support-bot.cedar
```

Pin `policy_hash` next to `manifest_hash` in CI; both move together because both come from the
manifest. See [policy-export.md](policy-export.md).

On the call path, `docket.gateway.GateCheck` (SDK) does the freeze and grant checks and hands the
policy context to your engine. Two operands to set per gateway: `ttl_seconds` (default 5 — how long
a freeze can go unseen) and `max_stale_seconds` (default 30 — how long the gateway serves when the
registry is unreachable before it answers 503). A 423 means the agent or its tenant is frozen;
a 503 means the gateway lost the registry; a 403 `policy denied` means your engine said no.
See [gateway-adapter.md](gateway-adapter.md).
