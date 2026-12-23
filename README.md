# docket — the registry for agents

[![CI](https://github.com/ilkerhalil/agent-registry/actions/workflows/ci.yml/badge.svg)](https://github.com/ilkerhalil/agent-registry/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](pyproject.toml)

**docket is a small service that answers five questions about your agents — with a runtime that is
forced to obey the answers.**

Six months after the first agent ships, someone asks: *which version is in production? what can it
reach? who owns it? what was live on the day of the incident? if we decide at 03:00 that it must stop,
how long until it actually stops?* Nothing is broken that day. The agent is running fine. What is
broken is that the answers live in a wiki page, and a wiki page has no power over a process.

> Agent sprawl is not a documentation problem. It is a runtime problem.

**If you can answer all five in under a minute, you do not need this project.** Keep your README and
come back when the second team asks who owns what. If you cannot — and especially if the answer to the
fourth is "we'd check the deploy log, if it still exists" — read on. The full argument, including what
adoption costs and when *not* to do it: [**docs/why-docket.md**](docs/why-docket.md).

## The fixes teams try first, and where each one stops

| The usual answer | What it genuinely gives you | Where it stops |
|---|---|---|
| A wiki page or spreadsheet | A snapshot of intent | Wrong the moment someone deploys a hotfix — and *confidently* wrong. Cannot stop a process. |
| Naming conventions + `CODEOWNERS` | Ownership in Git | Ownership is not permission: it says who to ask, not what the process may reach |
| An API gateway / service mesh | In-flight enforcement (mTLS, allow-lists, rate limits) | Decides per call, not per version; by the time it sees traffic the agent already started |
| Observability + alerts | Traces, cost, dashboards | Reports that a retired version is serving traffic; does not refuse it |
| "We review every PR" | Human judgement | Does not survive hand-edited config in a deploy pipeline, and produces no machine-checkable evidence |
| MLflow / model registry | Model metrics and artifacts | No agent identity, tool scope, permission sets or retirement semantics |
| Kubernetes ConfigMap | Distribution and rollout | Ships config without an eval gate, a signature, or an audit of who allowed it |

All seven fail at the same joint: nothing binds **(a) what the code is, (b) what it may reach,
(c) the evidence it was checked, and (d) the running process** — with a mechanism that makes
disagreement impossible instead of impolite.

## What docket does about it

Three contracts, each enforced somewhere the application cannot argue with:

| Contract | What it means | Why it cannot be bypassed |
|---|---|---|
| **Manifest** | What the agent is, what it may reach, how it is evaluated | Immutable: a change is a new row, never an `UPDATE`; `manifest_hash = sha256(canonical manifest)` |
| **Runtime** | Runs only what the registry resolved | Verifies the signature, re-hashes the manifest locally, refuses expired manifests, stops when the cache TTL runs out |
| **Audit** | Who promoted what, when | Postgres trigger rejects `UPDATE` and `DELETE` on `audit_event` |

Each contract has a test that fails if the enforcement is removed, and each was built against a
specific failure: [what it took to make them hold](docs/building-it.md).

```
   manifest.yaml ──► CI gate (13 checks) ──► registry ──► promote (gate re-runs server-side)
   in your repo                             │  immutable versions, deployments, audit
                                            │
   agent process ◄── verified manifest ◄── resolve ◄── signed response
                     runtime re-hashes      (HMAC or Cosign)
```

## Is this proportionate for you?

**A good fit when:** more than a handful of agents, or more than one team; agents touch data with
different sensitivity; you already run Postgres; someone will own an on-call rota for the thing that
sits in every agent's start-up path.

**Not a good fit when** — literally, not as a disclaimer:

- **Fewer than ~3 agents, one team.** A manifest file plus review is proportionate.
- **You do not control the runtime.** If the agent runs inside a vendor's SaaS, a registry is
  documentation with extra steps.
- **You cannot produce eval evidence and will not invest in it.** Half the value is the gate; a
  registry with an unchecked gate is a version log.
- **You need sub-second per-call authorisation.** docket decides at resolve time and bounds the stop
  window with a cache TTL (measured: **1587 ms** with a 2000 ms TTL). Per-call policy belongs in a
  gateway, or in OPA in front of your tools.

## What it costs

- **One service and a database.** A container plus Postgres 16. No broker, no operator, no second
  control plane.
- **A manifest per agent**, around 40 lines. The first one takes an hour, because it forces answers to
  questions nobody had written down.
- **An eval suite that produces evidence.** Without it, check 2 refuses your first promotion. Plan
  that as work, not as a side effect.
- **One step in your delivery flow:** `promote` instead of "deploy the branch".
- **Someone on call for the registry.** It sits in the start-up path of every agent; when it is down,
  agents start from their last verified cache until it expires.

What that costs in wall-clock time, measured on one worker with the database on the same host: a
resolve holds **p95 under 100 ms up to ~75 requests/second** (27 ms median at one concurrent caller),
the thirteen gate checks take **0.070 ms**, and the transparency root is **5.5 ms at 20,000 leaves**
(median, in-process) — constant in the ledger size, because the Merkle subtrees are stored and a
request only folds O(log n) nodes; the first request builds the tree once (2.5 s for 20,000 rows).
The numbers, the machine and the three scripts that produce them:
[**docs/performance.md**](docs/performance.md).

Staged rollout with exit criteria and rollbacks per stage:
[**docs/adoption.md**](docs/adoption.md).

## Quickstart — ten minutes

Two ways in. Both start from one `.env` — the signing key is the one thing the server refuses to
run without:

```bash
cp .env.example .env
sed -i "s|^REGISTRY_SIGNING_KEY=.*|REGISTRY_SIGNING_KEY=$(openssl rand -hex 32)|" .env
```

The container path needs nothing else but Docker:

```bash
docker compose up -d --build     # app :8100, Postgres :5433
```

The image is also published to GHCR on every version tag:
`docker pull ghcr.io/ilkerhalil/agent-registry:latest` (`compose` builds from source instead).

```
$ curl -s 127.0.0.1:8100/healthz
{"status":"ok"}
```

Then open <http://127.0.0.1:8100/ui>. The registry refuses to start without a signing key
(`REGISTRY_SIGNING_KEY is not set; the server refuses to sign manifests with an empty key`), which is
why the second command exists — the example file ships the key empty on purpose.

The source path is what you want for development, and it runs the whole chain against the same
database. It needs the client SDK checked out as a sibling (`../agent-registry-sdk`), because the dev
extras install it editable:

```bash
git clone https://github.com/ilkerhalil/agent-registry.git
git clone https://github.com/ilkerhalil/agent-registry-sdk.git   # must sit next to the registry
cd agent-registry
docker compose up -d db          # Postgres 16 on 127.0.0.1:5433
uv sync --extra dev
uv run docket init-db            # → schema applied
uv run docket doctor             # → RESULT: OK, or the reason it will not run
uv run docket import-mcp --from-registry https://registry.modelcontextprotocol.io \
  --tenant acme --dry-run        # → what a federated catalogue would add (pending, never approved)
uv run python examples/demo.py   # register → version → eval → promote → resolve → audit
```

The demo reads the versioned catalogues that sit beside the app (`catalogs/*.yaml`, or the copies
packaged in the wheel when you are outside a checkout). They are the baseline the gate checks
against; if you have already pointed another example at the same database and it rewrote a shared
row, the gate refuses (`team not defined`) — that is the gate working, not the demo breaking. Use a
fresh database:

```bash
createdb -h 127.0.0.1 -p 5433 -U registry agentregistry_demo
DATABASE_URL=postgresql://registry:registry@127.0.0.1:5433/agentregistry_demo uv run python examples/demo.py
```

Real output:

```
▸ 1. Register the agent
  ✓ agent registered

▸ 2. Version 2.3.364 (immutable manifest)
  ✓ manifest_hash sha256:ec1a896218a4f5a76…

▸ 3. Eval result + validation
  ✓ eval passed · success_rate 0.947

▸ 4. Promote (the gate re-runs server-side)
  ✓ active in prod

▸ 5. Runtime resolve — signed manifest
  ✓ version 2.3.364 · signature hmac-sha256:a93bce5793…

▸ 6. Runtime SDK verification
  ✓ SDK verified the signature · claim-triage@2.3.364
  ✓ tampered manifest rejected → manifest hash does not match the hash in the response

▸ 7. Audit trail (append-only)
  · version.promote              version
  · version.validate             version
  · version.create               version
  · agent.register               agent

Done: register → version → eval → promote → signed resolve → audit.
```

Step 6 is the one that matters. The runtime is handed a manifest whose `data_scopes` were changed
after signing. It recomputes the hash, sees the mismatch and refuses to run the agent. A signature
check alone would pass — the signature covers `manifest_hash`, so unless the content is re-hashed
locally, a tampered manifest still verifies.

## The suite

Four packages, one contract:

| Package | What it is |
|---|---|
| `docket-server` | This repo: control plane, API, audit ledger, gate CLI |
| `docket-sdk` | Client contract — manifest, signed resolve, grants, evidence (no server deps) |
| `docket-runner` | Runs an agent under a grant; MCP lock, journal, telemetry |
| `docket-evalkit` | Produces the eval evidence the gate accepts |

All four are on PyPI. `docket-server` arrived last because its wheel was missing the schema and the
catalogs: `docket init-db` would have failed for anyone who installed instead of cloning. The wheel
carries both now, so the index is a real install path, not a stub.

```
pip install docket-sdk        # the client contract (import docket)
pip install docket-runner     # run an agent under a grant
pip install docket-evalkit    # produce the eval evidence the gate accepts
pip install docket-server     # the control plane (docket init-db && docket serve)
```

Verified from a clean virtualenv: `0.2.0` for the sdk, `0.1.4` for the runner, `0.1.2` for the evalkit,
`0.10.2` for the server; the server install runs `init-db` (27 migrations), `doctor`, `import-mcp` and
`serve` against a scratch database. The tag order, the trusted-publisher setup
and the failure modes are in [docs/publishing.md](docs/publishing.md) · [CHANGELOG](CHANGELOG.md).

The GitHub repositories keep their original names (`agent-registry`, `agent-registry-sdk`,
`agent-runner`, `evalkit`); the distribution names are `docket-*`. The CLI is `docket`
(`agent-registry` stays as an alias).

## The gate — 13 checks, twice

The same gate runs in your CI and again **server-side on promotion**. A client claiming "the gate
passed" is not trusted, because CI is where the manifest came from.

| # | Check | It stops |
|---|---|---|
| 1 | Manifest schema valid | malformed manifests reaching production |
| 2 | Eval evidence complete — case counts, dataset hash, harness version, timestamps — and signed when the deployment requires it | a `success_rate` typed by hand |
| 3 | Eval thresholds met, no regression against the active version | "it feels better" promotions |
| 4 | `data_scopes` ⊆ owning team's allow-list | a version quietly widening its access |
| 5 | Owning team defined, on-call known | orphaned agents with no one to page |
| 6 | Every tool is in the tool catalogue | agents calling tools nobody owns |
| 7 | Every tool's `required_scopes` are contained in the manifest's `data_scopes` | an agent promoted with `branch_assign` while declaring only read access |
| 8 | Every tool's MCP server is registered and still approved | an agent calling through a server you revoked last month |
| 9 | Every declared skill is in the skill catalogue | a manifest calling a prompt nobody owns |
| 10 | Every skill's `required_scopes` are covered by `data_scopes` | a skill that routes claims while the manifest declares read-only access |
| 11 | Every model in `model_policy` is in the model catalogue | shadow models |
| 12 | Every `allowed_callers` entry is in the caller catalogue (passes with "no allowed_callers declared" when the field is absent) | a manifest naming a system nobody has registered — the gateway would be guarding a name it has never heard of |
| 13 | No scope conflict with the active version | two versions fighting over the same scope |

Run it locally, exactly as CI does:

```bash
uv run docket gate --manifest examples/claim-triage.manifest.yaml \
                   --eval-result examples/claim-triage.eval.json
```

```
[PASS] manifest_schema  claim-triage@2.3.1
[PASS] eval_evidence    300 cases · sha256:7b1e4c9a2f8d35… · docket-evalkit-0.1.1 · unsigned, not required
[PASS] eval             0.947 ≥ 0.920
[PASS] data_scopes      all scopes allowed
[PASS] team             on-call: hasar-nobet
[PASS] tools            all tools registered
[PASS] tool_scopes      3 tools within 3 declared scopes
[PASS] tool_server      no tool names a server
[PASS] skills           all skills registered
[PASS] skill_scopes     2 skills within 3 declared scopes
[PASS] models           all models registered
[PASS] callers          no allowed_callers declared
[PASS] scope_conflict   no conflict

RESULT: PASS
```

The same gate is runnable in the other direction: `examples/broken/` ships one manifest per check, so
its behaviour is something you execute rather than something you trust.

```bash
bash examples/gate_all.sh     # pass=3 fail=7, each failure names its check
```

| Example | What it shows |
|---|---|
| `claim-triage` | Happy path: three tools, classifier + escalation model, human gate above a threshold |
| `support-triage` | Second domain: ticket creation, narrower scopes, stricter human gate |
| `kb-rag` | Retrieval-augmented answering: embeddings, one read-only scope, citation-grounding suite |
| `broken/unknown-tool` | Fails check 6 — calls a tool nobody registered |
| `broken/tool-scope-gap` | Fails check 7 — uses `branch_assign`, declares read-only scopes |
| `broken/revoked-server` | Fails check 8 — its tool is served by an MCP server the catalogue revoked |
| `broken/skill-scope-gap` | Fails check 10 — declares `branch-router` with read-only scopes |
| `broken/unregistered-model` | Fails check 11 — a shadow model in `model_policy` |
| `broken/scope-escape` | Fails check 4 — asks for a scope its team may not have |
| `broken/low-eval.json` | Fails checks 2–3 — success rate below the manifest's own threshold |
| `runtime_offline.py` | The SDK with no registry: cache fallback, expiry, tamper rejection |
| `http_walkthrough.sh` | The same lifecycle over plain HTTP with `curl` and `jq` |

`tests/test_examples.py` keeps them honest: a gate rule change fails the suite instead of quietly
turning the examples into wrong documentation.

### Policy as code — and CI sees the same rules

Rules live in the `policy` table (versioned, hashed, tenant-scoped, `*` for global) and are evaluated
**on promotion**. CI can evaluate the identical set by exporting it:

```bash
$ uv run docket policy export --out policies.yaml     # from the registry
exported 1 policy(ies) to policies.yaml

$ uv run docket gate --manifest examples/claim-triage.manifest.yaml \
                     --eval-result examples/claim-triage.eval.json \
                     --policy policies.yaml
[PASS] policy           ok (sha256:17ebc2e5…)
RESULT: PASS
```

Two policies, one unchanged manifest — the gate answers differently:

```
$ ... --policy permissive.yaml        # max_budget_usd_per_task: 1.0
[PASS] policy           ok (sha256:35b52ad4…)
RESULT: PASS

$ ... --policy strict.yaml            # min_success_rate: 0.99
[FAIL] policy           success_rate 0.947 is below policy minimum 0.99
RESULT: FAIL
```

Rules: `require_human_gate_for_criticality`, `max_budget_usd_per_task`, `max_latency_p95_ms`,
`deny_tools`, `allow_tools`, `deny_models`, `max_data_scopes`, `min_success_rate`,
`require_attestation`, `required_approvals_for_criticality`,
`approvals_on_content_change`, `required_approver_roles`, `require_package_digest`,
`require_eval_subject`, `max_previous_version_resolve_hours`.

- **A typo cannot become a silent no-op.** `max_budget_usd_per_taskk` is refused at write time
  (`422 invalid_policy`, listing the known rules) and by the CI gate (exit 2), because a rule that
  never matches is worse than a rule that fails.
- **No evidence is not a pass.** `min_success_rate` with no eval result fails closed:
  `policy requires success_rate >= 0.9 but no eval result exists`.
- **The decision remembers its rules.** A promotion row carries `policy_hash` (the combined hash of
  the active set) and the promote response returns it, so "which policy allowed this?" survives the
  next policy edit.
- Policy is tenant-scoped and additive: a tenant's rules apply alongside the global ones, and only
  `required_approvals_for_criticality` can raise a requirement, never lower it.

### Eval evidence — a number is not proof

A bare `success_rate` can be typed by anyone, so the gate demands the surrounding facts as well:

```json
{
  "suite": "claim-triage-v4",
  "success_rate": 0.947,
  "total_cases": 300,
  "dataset_hash": "sha256:7b1e4c9a2f8d35e60c1b7a94d2f8e31c…",
  "harness_version": "docket-evalkit-0.1.0",
  "started_at": "2026-11-14T09:12:03Z",
  "finished_at": "2026-11-14T09:41:27Z",
  "suites": {
    "regression-core": {"passed": true, "success_rate": 0.95, "total_cases": 150},
    "adversarial":     {"passed": true, "success_rate": 0.944, "total_cases": 150}
  }
}
```

Every field is required, timestamps must carry a timezone and move forward, and the per-suite case
counts must add up to `total_cases`. Missing evidence fails the gate before any threshold is
discussed — and because the payload is stored content-addressed, the evidence cannot be edited
afterwards.

**Signing it closes the remaining hole.** A number you accept on trust is a number anyone can write;
an attestation makes the producer prove it holds the key:

```python
from agent_registry.eval_attestation import build_attestation
from agent_registry.signers import get_signer

payload = {..., "suite": "claim-triage-v4", "success_rate": 0.947}
payload["attestation"] = build_attestation(payload, get_signer(settings))
```

To verify with public keys only, set `EVAL_PUBLIC_KEYS_DIR` and let CI sign with Ed25519
([Operations](docs/operations.md#eval-evidence-keys-ed25519)).

The signature covers the canonical payload with the `attestation` field removed, so changing a single
digit afterwards breaks it — including at promotion time, when the gate re-verifies what was stored.
Turn enforcement on for production deployments:

```bash
EVAL_REQUIRE_ATTESTATION=true uv run docket serve
uv run docket gate --manifest ... --eval-result ... --require-attestation
```

What this does **not** do: the registry still does not run evaluations. It guarantees that the
evidence is complete, self-consistent, bound to the manifest's suite, immutable, and — when signing
is required — produced by a holder of the signing key. If you need the gate to be the evaluator, that
is a different product; see the note in `PLAN.md`.

## Stopping an agent, and explaining a refusal

Two questions an operator asks after an incident, and both have a machine-readable answer.

**How fast can an agent be stopped?** `:freeze` is append-only and enforced in two places:

```bash
$ uv run docket freeze denizbank/claim-triage --reason "prompt injection in the wild"
frozen denizbank/claim-triage · cursor <n> · resolve now returns 423
$ curl -s localhost:8100/v1/agents/denizbank/claim-triage/resolve -H "Authorization: Bearer ***" | jq -r '.error, .detail.reason'
agent_frozen
prompt injection in the wild
```

- **New runs** stop immediately: `resolve` returns `423` (the credential is fine, the resource is
  locked), with the reason, who froze it and when. `docket freeze --tenant acme --reason "..."`
  is the same switch at tenant scope: one event, every agent in it answers `423 tenant_frozen`, and
  `:unfreeze` at tenant scope never lifts an individual agent's freeze. An agent freeze can also be
  set by the owner team's `publisher` key; lifting one takes two people — the owner team calls
  `:request-unfreeze`, a `security` approver confirms with `:unfreeze?request_id=…`, and the requester
  cannot approve their own request (`409 self_approval`). A lone `:unfreeze` is `409
  second_approver_required`.
- **Running agents** poll `GET /v1/revocations?since=<cursor>` through the SDK and check the cached
  answer before **every** model call and every tool call. The bound is the cache TTL — 2 s by default
  — not the grant lifetime. Measured: `agent-runner/examples/e2e_freeze.py` froze a live run three
  times and it stopped in **1592, 1589 and 1593 ms**, 200 ms per step. `:unfreeze` is another event on
  the same cursor, so recovery needs no redeploy.
- **Fail-closed:** a run that has been going while the registry stayed unreachable for 30 s aborts
  with `AgentFrozen` rather than assuming it is allowed.
- The abort is attested: `outcome=aborted`, `error_code=agent_frozen`, and a frozen run is written to
  the journal as `status=error`, so it can never become an eval case.

**Why was this refused?** Every refusal — schema validation, auth, a gate check, a frozen agent —
returns a `decision_id` and is stored:

```bash
$ curl -s -X POST localhost:8100/v1/agents -H "Authorization: Bearer ***" -d '{}' | jq -r .decision_id
dec_<12 hex>
$ uv run docket explain dec_<12 hex>
2026-12-10T10:02:02Z  422  invalid_request
  actor   ci-bot
  tenant  denizbank
  request POST /v1/agents  (request_id <hex>)
  message request body failed validation
  detail
  {"fields": [{"loc": "body.name", "msg": "Field required"}]}
```

Ids and cursors differ per run; the fields above are what the commands print. The record carries
actor, tenant, path, status, code and the field-level detail. `docket explain --last` is the "what
just failed?" loop; `docket decisions prune --keep-days 90` is the retention knob. It is a diagnostic
trail, separate from the audit ledger and its Merkle proofs. Both transitions (`agent.freeze`,
`agent.unfreeze`) are audit events, so they land in the transparency log like any other state change.

## Running the service

```bash
docker compose up -d db
uv run docket init-db

REGISTRY_API_KEYS='{"pub-1":{"actor":"ci","roles":["publisher"],"tenants":["acme"]},
                    "rt-1":{"actor":"runtime","roles":["runtime"],"tenants":["acme"]},
                    "sec-1":{"actor":"sec","roles":["security"],"tenants":["*"]}}' \
REGISTRY_SIGNING_KEY='change-me-in-production' \
uv run docket serve --port 8100
```

Interactive API docs: <http://127.0.0.1:8100/docs>

Or run the whole stack in containers. Compose reads `.env`, so the key has to exist before it will
start — `REGISTRY_SIGNING_KEY` is required and `REGISTRY_API_KEYS` has to name your tenants:

```bash
cp .env.example .env
sed -i "s|^REGISTRY_SIGNING_KEY=.*|REGISTRY_SIGNING_KEY=$(openssl rand -hex 32)|" .env
docker compose up -d --build   # db + app → http://127.0.0.1:8100/ui
```

The `.env.example` keys are `denizbank`-scoped dev keys; edit them before exposing the port to
anything but localhost.

For every deployment shape — Compose, published wheels, the GHCR image, a source checkout, and
Kubernetes (Helm chart with bundled or external Postgres, plus the admission webhook) — see
[docs/deploy.md](docs/deploy.md).

Every endpoint except `/healthz` requires `Authorization: Bearer …`. The actor and its roles come
from the key, never from a client-supplied header. The page at `/ui` is the one exception: it is a
static shell, and the calls it makes carry your key.

For an Identity Provider, set `OIDC_ISSUER`, `OIDC_AUDIENCE` and either `OIDC_JWKS_URL` or
`OIDC_HS256_SECRET`; the `sub`, `roles` and `tenants` claims become the principal. Behind a trusted
mTLS-terminating proxy, `TRUST_CLIENT_CERT_HEADER=true` accepts
`X-Client-Cert-Subject/Roles/Tenants` — the proxy must overwrite those headers.

**Four-eyes, and by role when the change calls for it.** With `PROMOTION_REQUIRED_APPROVALS=2`
every promotion stays pending until a second actor approves. The promote response and the audit
record carry `change_class`: a candidate that only moves `purpose`, `evals`, `sla`, `retirement` or
`version` is a *content* change; anything touching `tools`, `skills`, `data_scopes`,
`model_policy`, `owner`, `tenant`, `human_gate`, `allowed_callers`, `pilot_groups` or
`cloud_allowed` is an *authority* change. Approval is required every time by default; a policy with
`approvals_on_content_change: false` (and no policy setting `true`) lets a content-only change
through and records `approval_skipped: content_only`. `required_approver_roles` maps a changed
field to the roles its approvers must hold (`{"cloud_allowed": ["security", "compliance"]}`):
approvers may present `publisher`, `security` or `compliance` keys, their roles are stored on the
approval, and until both the count and the roles are satisfied the promotion stays pending with
`missing_roles` in the response.

**Binding evidence to a version.** Eval evidence may carry `subject.manifest_hash` (written by
`docket-evalkit run --subject-manifest`); a subject naming another manifest is always refused, and
`require_eval_subject` also refuses evidence without one. A rollback keeps the source version's
hash and records it in the audit log. `require_package_digest` refuses publication without
`package_digest`.

**Renewing a grant for an older version.** `resolve?version=` serves a version that was published in
that environment, unless it is blocked, retired or frozen, for at most
`max_previous_version_resolve_hours` (default 24; `0` allows the live version only) after its
successor was published. A version withdrawn without a successor, or in a drained region, is
refused.

### Endpoints

```
POST /v1/agents                                register an agent
POST /v1/agents/{tenant}/{name}/versions       new immutable version
POST /v1/grants/verify                         verify a grant without the signing key
GET  /v1/keys                                  grant public keys (JWKS)
GET  /v1/agents/{tenant}/{name}/versions/{semver}/eval   eval evidence + artifact
GET  /v1/agents/{tenant}/{name}/versions/{semver}/agent-manifest  signed v0.2 Agent Manifest (COSE_Sign1)
POST /v1/agents/{tenant}/{name}/versions/{semver}:validate
POST /v1/agents/{tenant}/{name}/versions/{semver}:promote
POST /v1/agents/{tenant}/{name}/versions/{semver}:rollback
POST /v1/agents/{tenant}/{name}/versions/{semver}:deprecate
POST /v1/agents/{tenant}/{name}/versions/{semver}:retire
POST /v1/agents/{tenant}/{name}/versions/{semver}:block   refuse a bad version outright
POST /v1/promotions/{promotion_id}/approve     second-actor approval (four-eyes)
POST /v1/agents/{tenant}/{name}:retire         retire the whole agent
GET  /v1/agents/{tenant}/{name}/resolve?env=&region=&routing_key=&subject_type=&subject=&version=  signed resolve
POST /v1/agents/{tenant}/{name}/attest         runtime reports the version it loaded (+ subject_type, subject)
POST /v1/agents/{tenant}/{name}/deployments/{env}/{region}:drain  stop routing to a region
GET  /v1/agents?tenant=&owner=&stale=&limit=&offset=  inventory (agents + total)
GET  /v1/agents/{tenant}/{name}                one agent: active version, scopes, freeze state
GET  /v1/agents/{tenant}/{name}/versions       versions, states, eval evidence
GET  /v1/agents/{tenant}/{name}/deployments    env/region → version, status
GET  /v1/agents/{tenant}/{name}/promotions     who asked, who approved, under which policy
GET  /v1/audit?object_type=&object_id=         audit trail (cursor + time filters)
GET  /v1/export/audit?tenant=&since=&until=    compliance export (JSONL)
GET  /v1/transparency/root                     Merkle root over the audit ledger
GET  /v1/transparency/proof?audit_id=          inclusion proof for one audit row
GET  /v1/transparency/consistency?from_size=   prove nothing was removed between two roots
GET  /metrics                                  Prometheus text format (security role)
PUT  /v1/catalogs/tools/{name}?tenant=         register a tool (publisher/security)
PUT  /v1/catalogs/models/{name}?tenant=        register a model
PUT  /v1/catalogs/teams/{name}?tenant=         team, on-call, allowed scopes
GET  /v1/catalogs/tools|models|teams?tenant=   read the effective catalogues (file + registry, `source`)
GET  /v1/catalogs/{kind}/{name}/impact         which active agents use it (servers: tools + versions)
PUT  /v1/catalogs/tools/{name}/approval        approve a tool schema hash
DELETE /v1/catalogs/tools/{name}/approval      withdraw that approval (security)
PUT  /v1/catalogs/servers/{name:path}?tenant=  register an MCP server: transport, endpoint, fingerprint
GET  /v1/catalogs/servers|servers/{name:path}  servers, their status, the tools pointing at them
DELETE /v1/catalogs/servers/{name:path}?tenant= revoke it (security)
                                               (`:path` because registry names are `io.github.user/name`)
PUT  /v1/catalogs/skills/{name}?tenant=        register a skill with its required scopes (publisher/security)
GET  /v1/catalogs/skills|skills/{name}?tenant= effective skill catalogue and one skill (`source`, agents)
DELETE /v1/catalogs/skills/{name}?tenant=      remove a registry row (security; a shipped file skill stays)
POST /v1/catalogs/tools/{name}/observations    a runtime reports the schema hash it read
GET  /v1/catalogs/tools/{name}/observations    that history, and whether it drifts from the approval
PUT  /v1/policies/{name}?tenant=               policy-as-code rules (security)
GET  /v1/policies?tenant=                      active policies
GET  /v1/spend?tenant=&since=&until=           cost per agent and model (security/publisher)
PUT  /v1/webhooks/{name}?tenant=               lifecycle webhook subscription (security)
GET  /v1/webhooks?tenant=                      subscriptions (secrets never returned)
POST /v1/agents/{tenant}/{name}:freeze         stop an agent (423 from then on) — security or the owner team
POST /v1/agents/{tenant}/{name}:request-unfreeze  the owner team asks; a security approver confirms
POST /v1/agents/{tenant}/{name}:unfreeze?request_id=  lift it (two distinct actors)
POST /v1/tenants/{tenant}:freeze               stop every agent in a tenant
POST /v1/tenants/{tenant}:unfreeze             lift it (agent-level freezes survive)
GET  /v1/revocations?since=                    freeze events after a cursor (&scopes=all: scoped ones)
POST /v1/freezes                               freeze one tool, model or all writes
POST /v1/freezes:request-unfreeze · :unfreeze  lift it (two distinct actors)
GET  /v1/policy-bundle?env=&format=            every policy in force in one environment
GET  /v1/frozen                                who is frozen right now
GET  /v1/decisions/{decision_id}               why a request was refused
GET  /ui                                       the page: the four questions, one screen each
GET  /healthz                                  liveness
GET  /readyz                                   readiness (database ping)
```

### The UI — the questions, one screen each

`/ui` is a static page served by this same process: no build step, no dependency, no data of its own.
It calls the API with the key you paste, keeps that key in the tab's session storage, and renders
nothing it cannot read with that key's roles.

![Overview: agents, freeze state, spend, refusals](docs/screenshots/overview.png)

Catalog reads (`GET /v1/catalogs/…`) show the **effective** catalogue the gate uses: the shipped
entries from `catalogs/*.yaml` plus the registry rows, with `source: "catalog"` or `"registry"` on
each row. A registry row wins on a shared name; deleting a registry row removes only that override,
not the shipped entry — changing a shipped entry is a reviewed commit to `catalogs/`.

| Screen | The question it answers |
|---|---|
| Overview | what exists in this tenant, what is live, what is frozen, what it costs |
| Agent detail | which version is active, what it may reach, what changed, who approved it |
| Frozen | what is stopped right now, why, and by whom — with the switch to lift it |
| Refusals | why a request was refused, field by field, from the stored decision record |
| Audit | what happened, in order, from the append-only ledger |
| Transparency | the signed Merkle root, and one audit row's inclusion proof — verified in the browser |
| Catalogs | tools, skills, models and servers — shipped file entries and registry rows, what depends on them |
| Spend | cost per agent and per model, from the run attestations |

![Agent detail: active version, scopes, versions, deployments, promotions](docs/screenshots/agent.png)

Read-only by design, with one exception: **freeze**, because during an incident the switch belongs
where the operator already is. That action needs a `security` or `publisher` key, and its reason is
stored and audited like any other freeze. Unfreezing is two people: the button opens a request (or
reuses the open one), and a **different** security key confirms it — connect with that key and press
Unfreeze again, or run `docket unfreeze <tenant>/<name> --request-id N`. The same key cannot approve
its own request (`409 self_approval`). Every refusal — including an attempt from the wrong role —
lands in the Refusals screen with its `decision_id`, so "the button did nothing" has an answer.

Roles, unchanged from the API: a `publisher` key reads agents, frozen state, refusals and spend; audit
needs `security`. The page itself needs no key to load; only its calls do.

The same answers exist off the page, for a terminal or a script:

```
$ uv run docket agent acme/claim-triage-runner-e2e
acme/claim-triage-runner-e2e  running
  owner      claims-platform
  purpose    Triage incoming claims and route them to the right desk
  active     1.0.8930  sha256:6db52de269121…  since 2026-12-04 12:55
  eval       0.947
  model      fake-small   criticality -
  scopes     claims:read, kb:read
  tools      kb.search, crm.lookup
  versions   2 (1 active, 0 retired)   deployments 1 active
    1.0.8930     active       e2e  2026-12-04 12:55
    1.0.4526     deprecated   e2e  2026-12-04 11:42
```

`--json` prints the same object the UI reads, versions included.

![Refusals: every 4xx with its decision id and detail](docs/screenshots/refusals.png)

### MCP: the tool, the server, and the schema that drifted

A tool catalogue entry is an approval, and an approval is now three facts: which schema is approved
(`schema_hash`), what that schema may reach (`required_scopes`, refused with `422
approval_incomplete` when an approval names a schema and no scopes), and which MCP server serves it
(`server`, refused with `422 unknown_server` when that server was never registered).

The registry keeps the server as an object of its own — transport, endpoint, fingerprint — because
"which process is this tool actually coming from" used to live only in the runtime's `mcp.lock.json`,
in someone's Git checkout:

```
$ curl -X PUT "$REGISTRY/v1/catalogs/servers/policy-mcp?tenant=denizbank" \
       -H "Authorization: Bearer $PUBLISHER_KEY" -H 'Content-Type: application/json' \
       -d '{"transport":"http","endpoint":"https://mcp.internal/policy","fingerprint":"fp-policy-1"}'
PUT  /v1/catalogs/servers/policy-mcp   {"transport":"http","endpoint":"https://mcp.internal/policy","fingerprint":"fp-policy-1"}
PUT  /v1/catalogs/tools/policy_lookup  {"owner":"platform","server":"policy-mcp","schema_hash":"sha256:…","required_scopes":[]}
GET  /v1/catalogs/servers              → the server, its status, and how many tools point at it
```

And a runtime can report what it actually read, which is what turns drift from a lock-write-time
discovery into an event:

```
POST /v1/catalogs/tools/policy_lookup/observations
{"schema_hash":"sha256:…","server":"policy-mcp","fingerprint":"fp-policy-1"}
→ {"approved": false, "drifted": true, "approved_hash": "sha256:…", "observed": {...}}
```

![Catalogs: the approved schema, what a runtime saw, and the drift badge](docs/screenshots/ui-catalogs.png)

`docket-runner mcp-lock --registry <url>` sends those observations on every lock — before it decides,
so a drifted schema reaches the ledger even when the lock write is refused (`--no-report` keeps a run
offline). The two sides live in different repositories and each was green against its own fake; the seam
is covered by `tests/e2e/test_runner_registry.py`, which runs the real CLI against a real registry and a
real stdio MCP server, and by a separate CI job.

When the reported hash differs from the approved one the response says `drifted`, an audit event
(`tool.schema_drift`) records both hashes and fires any webhook subscribed to it, and the tool list
carries `drift: true` so the UI can show it without a second round-trip. Matching observations are
recorded too — "nobody has looked" and "it looked fine an hour ago" are different states, and only
one of them is reassuring.

![Schema history for one tool: which server reported which hash, and when](docs/screenshots/ui-schema-drift.png)

### Runtime side

```python
from agent_registry.runtime import AgentRuntime

runtime = AgentRuntime(
    base_url="http://127.0.0.1:8100",
    api_key="rt-1",
    signing_key=os.environ["REGISTRY_SIGNING_KEY"],
    tenant="acme",
)

agent = runtime.resolve("claim-triage", env="prod")
agent.manifest_obj.data_scopes  # what this version may actually reach
```

If the registry is unreachable, the SDK falls back to the last verified copy on disk — but only until
its `expires_at` passes. Expired, unsigned or tampered: the agent does not start.

A dependency-free TypeScript client lives in `sdk/typescript/`: it re-hashes the manifest, verifies
the signature and grant, and rejects identity or audience mismatches. Run its tests with
`node --experimental-strip-types --test sdk/typescript/test/*.test.ts` (Node 22+).

Its manifest hash is computed from the **response text**, not from `JSON.parse` output: Python writes
`1.0` where JavaScript writes `1`, so a re-serialised manifest hashes differently and every signature
fails for a manifest whose budget is a whole number. A fixture generated by the Python SDK
(`scripts/emit_resolve_fixture.py`) is verified from both sides — one test rewrites it, the other
rejects it — so a change to the canonical form breaks CI instead of breaking a consumer.

The package builds to `dist/` (`npm run build`) and is ready to publish, but **it is not on npm yet**:
the name `@agent-registry/sdk` needs the scope to exist on the publisher's account first.

### `docket doctor` — what breaks before it breaks

A fresh install fails in boring ways: no signing key, a migration that never ran, a freeze someone
forgot to lift. One command checks the three layers:

```bash
$ uv run docket doctor
[✓] signing_key          backend hmac, kid default
[✓] schema               18 migration(s) applied
[✓] frozen_agents        nothing is frozen
[✓] pending_promotions   no expired pending promotions

RESULT: OK
```

Exit code 1 with a `[✗]` line when something is wrong, so it belongs at the top of a deploy
pipeline. "Unknown" never counts as healthy: every check prints ✓ or ✗.

### Spend, from the same rows you attest

Every run attestation carries `cost_usd`, so the spend report is a query, not a second bookkeeping
system:

```bash
$ uv run docket cost --tenant acme
acme: $0.001074 over 8 run(s) · window 2026-12-04T11:42:06Z → 2026-12-10T10:23:11Z
  claim-triage-runner-e2e  fake-small               4 run  $0.000894
  claim-triage-freeze      fake-small               4 run  $0.000180
```

`GET /v1/spend?tenant=&since=&until=` returns the same numbers as JSON, grouped by agent and by model
(model read from the version's manifest, not guessed). Runs that reported no price are counted
separately (`unpriced_runs`) instead of being folded into the total as zero — the same rule as an
unpriced model refusing to run: unknown is not free.

## Signing: HMAC now, Cosign when you need it

Both backends implement the same narrow interface (`sign` / `verify`), so callers do not change.

```bash
# default: shared secret, fine for a single trust domain
REGISTRY_SIGNING_KEY='...' uv run docket serve

# Sigstore: the signer holds the private key, the runtime holds only the public key
cosign generate-key-pair --output-key-prefix ./cosign
SIGNING_BACKEND=cosign COSIGN_KEY_PATH=./cosign.key \
COSIGN_PUB_KEY_PATH=./cosign.pub COSIGN_PASSWORD=... uv run docket serve
```

With Cosign there is no shared secret to leak, and signatures travel with a Sigstore bundle.

### Grant keys and Kubernetes enforcement

Grants can be signed with a dedicated Ed25519 key, separate from the manifest key:

```bash
docket keys generate --kid k1 --dir ./keys
GRANT_SIGNING_KEY_PATH=./keys/k1.key GRANT_SIGNING_KEY_ID=k1 \
  uv run docket serve
```

Tools verify with the public key only — either `GRANT_PUBLIC_KEY_PATH=./keys/k1.pub` or
`GET /v1/keys` (JWKS). The private key never leaves the registry.

For Kubernetes, the validating admission webhook in `agent_registry.admission` rejects pods whose
annotations do not match the registry:

```
registry.io/agent          claim-triage
registry.io/tenant         denizbank
registry.io/env            prod
registry.io/version        2.3.1
registry.io/manifest-hash  sha256:...
```

Missing annotations, a resolve failure, or a version/hash mismatch deny the pod. The Helm chart in
`ops/k8s/helm/agent-registry` deploys the registry, the webhook and the webhook configuration;
enable enforcement per namespace with the `agent-registry.io/enforce=true` label.

## Interop: the catalogue can be federated, the grant can be enforced elsewhere

Two limits docket used to state and not solve: the catalogue only knew what you typed, and the grant
was enforced by nothing but the agent's honesty.

**Federation.** `docket import-mcp` reads the official MCP Registry API or a `server.json` file and
writes `mcp_server` rows — always as `pending`. The gate accepts only `approved`, so an imported server
cannot promote anything until a human says so:

```
$ uv run docket import-mcp --from-registry https://registry.modelcontextprotocol.io --tenant acme
imported 2 new, 0 updated, 0 unchanged, 1 skipped
every imported server is pending: approve with PUT /v1/catalogs/servers/{name} before its tools can promote
```

A re-sync never resurrects a revoked server and never silently re-approves a changed one: the report
lists `approved_untouched` so a human re-reads what they approved. Details and limits:
[docs/federation.md](docs/federation.md).

**Enforcement elsewhere.** docket is not a gateway, so it exports the decision instead:

```
GET /v1/agents/denizbank/claim-triage/versions/2.3.1/policy?format=cedar&env=prod
→ { "in_force": true, "policy": "permit ( … ) when { context.scopes.contains(\"claims:read\") … }",
    "policy_hash": "sha256:…" }
```

Cedar or Rego, deterministic, hash-pinnable in CI. The text carries six of the target
architecture's seven rules — the manifest's tool list, plus level-2 write approval, tainted-run
approval, batch-size approval, the sandbox→production block and pilot groups — read from tool
catalogue metadata (`kind`, `production`) and a documented `context` contract
(`context.approval_ids`, `context.tainted`, `context.batch_records`, `context.pilot_group`). If the version is not in force the export is
`forbid (principal, action, resource);` — a stale pipeline cannot keep granting yesterday's access.
`&target=agentcore&gateway_arn=arn:aws:bedrock-agentcore:…` emits the same decision in the shape
Amazon Bedrock AgentCore Policy accepts (`AgentCore::Action::"<Target>___<tool>"`). Wire the plain
Cedar into ToolHive, agentgateway's policy hook, or an Envoy `ext_authz` filter in front of OPA:
[docs/policy-export.md](docs/policy-export.md).

**On the call path.** `docket.gateway.GateCheck` (in the SDK) is the small companion for a gateway:
it caches `/v1/revocations` (TTL 5 s, fail-closed 503 after 30 s without the registry), verifies the
grant against the tool name and required scopes, and hands `tainted`, `batch_records`,
`pilot_group` and `approval_ids` to your policy engine — 423 for a frozen agent, 403 for a bad
grant or a policy denial. It carries the contract, not an engine: no policy evaluation, no taint
detection. LiteLLM hook, Envoy `ext_authz` and Cedar/OPA wiring:
[docs/gateway-adapter.md](docs/gateway-adapter.md), runnable in `examples/gateway_adapter.py`.

**Who it runs for.** `resolve` and `attest` accept an optional `subject_type`
(`customer|employee|system`) and an anonymised `subject` — written to the audit detail and the
`runtime_attestation` row, never a token (a `token` field or query parameter is a 422). Sending one
without the other is a 422; omitting both leaves the record exactly as before.

**Paused runs.** A run that waits for an approval is attested with `outcome=paused`. When it
continues, it attests again with the same `run_id` and `attempt` 2, 3, …, each part with its own
`cost_usd`; spend and outcome reports count the parts as one run. Without `attempt` a repeated
`run_id` is ignored, as before.

**A record that survives the deployment.** The grant proves what the agent may do *now*; it says
nothing to a third party a year later. `GET …/agent-manifest` signs the approved version as an
[Agent Manifest v0.2](docs/agent-manifest.md) (COSE_Sign1, Ed25519) with `profile:
"composition-only"`: the policy bundle — the exact Cedar text a gateway enforces — is what is bound;
the surfaces a registry cannot see (including the tool manifest: it does not record tool versions or
egress destinations) are declared unbound instead of invented.
The file verifies with the standard's own `manifest verify`, and CI runs that check on every push.

**Identity.** OIDC was already there; it now speaks the dialects IdPs actually use — `roles` or
`realm_access.roles`, `tenants` or `org.tenants`, configurable through `OIDC_ROLES_CLAIM` /
`OIDC_TENANTS_CLAIM` — and `docket doctor` calls the JWKS endpoint before you find out at 3 a.m.

## Evidence: every claim, and the command that produces it

This page is written to be checked, not believed:

| Claim | Command |
|---|---|
| The runtime refuses a tampered manifest | `uv run python examples/demo.py` (step 6) |
| Each gate check fails for the reason it names | `bash examples/gate_all.sh` |
| Policy changes the outcome of an unchanged manifest | `uv run docket gate --policy …` (`strict` vs `permissive`) |
| A freeze reaches a running agent in ~1.6 s | `python agent-runner/examples/e2e_freeze.py` |
| A refusal can be explained field by field | `uv run docket explain <decision_id>` |
| Cost is reported per agent and model | `uv run docket cost --tenant …` |
| The install is healthy before it is used | `uv run docket doctor` |
| The grant can be enforced by a gateway, not just trusted | `GET /v1/agents/{tenant}/{name}/versions/{semver}/policy?format=cedar` |
| A catalogue can be federated without being trusted | `uv run docket import-mcp --from-registry … --dry-run` |
| The approval is verifiable outside the deployment | `uv run docket export-manifest … -o m.cose` then `manifest verify m.cose --public-key …` |
| Audit events cannot be edited or deleted | `tests/test_audit.py` (trigger rejects `UPDATE`/`DELETE`) |
| An audit archive proves it was not edited | `uv run docket archive-audit --before … --out audit.jsonl` then `uv run docket verify-archive audit.jsonl` |
| Two simultaneous promotions leave one active version | `tests/test_concurrency.py` |

## Design decisions

- **Derived from Git, never hand-edited.** Changes arrive as PRs with a manifest; `manifest_hash` ties
  a version to its exact content. Allow manual edits and the audit trail stops meaning anything.
- **Versions are immutable.** No `UPDATE` on `manifest_json`; a change is a new row. `retired` never
  comes back — a rollback is a new version.
- **Promotion is transactional.** Gate re-check, state change, deployment row and audit event commit
  together or not at all.
- **Tenant isolation lives in the service layer,** not only in the query: `resolve` will not cross a
  tenant boundary even for a global key.
- **Eval results are content-addressed.** A validation stores `sha256(body)` in the database and the
  body in an artifact store; reading it back re-verifies the hash, so evidence cannot drift.
- **Regression is a gate, not a dashboard.** A new version may not drop more than
  `EVAL_MAX_REGRESSION` (default 0.02) below the active version's success rate.
- **Refusing is a feature.** Every unknown tool, unregistered model or missing owner fails closed —
  and every refusal is retrievable, instead of living in a log line.

## Limits — what this does not do

- **It does not stop a process that ignores the SDK.** The registry is authoritative for processes
  that ask. A host that never asks is a network-policy problem; see
  [docs/threat-model.md](docs/threat-model.md).
- **It does not evaluate models.** `docket-evalkit` produces evidence; the registry checks that it is
  complete, consistent, bound to the suite and, if required, signed — not that it reflects reality.
- **It records the MCP server, not the process.** Transport, endpoint and fingerprint are approved and
  revocable; a tool that names an unregistered server is refused at write time, and check 8 refuses to
  promote anything still pointing at a pending or revoked one. What it cannot see is the process: a re-registered
  server may present a new fingerprint without anyone being told, and a schema observation is the
  runtime's own word about itself.
- **It is not a gateway.** No per-call authorisation, no tool-call rate limiting, no DLP. What it can
  do is hand the decision to the gateway you already run: the exported Cedar/Rego policy
  (`/v1/agents/{tenant}/{name}/versions/{semver}/policy`) is the manifest's grant in a language
  OPA, ToolHive or agentgateway can evaluate. Nothing inside docket evaluates it, so without that
  wiring the grant is still a document the agent is trusted to respect.
- **It is not multi-region.** Region failover exists (`REGION_FAILOVER`, `?region=`), but the database
  is a single writer. Read replicas and a failover runbook are not in this repo.
- **Freeze latency is bounded by the SDK cache TTL** (2 s default). Lower it and you poll more; raise
  it and the stop window grows. That trade-off is explicit, not hidden.

## Tests

```bash
uv run pytest                                   # 708 tests pass; 6 skip (cosign/OTel absent)
uv run pytest --cov=src/agent_registry          # report; CI fails under 90%
COSIGN_BIN=$(command -v cosign) uv run pytest   # run the cosign tests too
```

The suite runs against its **own** database: `DATABASE_URL`'s name gets a `_test` suffix
(`agentregistry` → `agentregistry_test`), created on first run. This matters because every test
truncates all tables — pointing the suite at the demo database would erase it. The package refuses
to run against a name that does not end in `_test`, and `REGISTRY_TEST_DATABASE_URL` overrides the
target (same rule applies). The demo/e2e database is never touched.

Deliberately not split by marker:

- **Pure unit** — `manifest`, `signing`, `signers`, `states`, `gate`, `artifacts` with a fake S3 client.
- **Integration** — everything else against a real Postgres, schema applied per session, tables
  truncated between tests.
- **Test-database contract** — `test_dbtest.py` pins the derivation rule and proves a shared
  database is refused instead of truncated.
- **Real network** — `test_http_e2e.py` starts uvicorn on a free port and drives the runtime SDK over
  HTTP, covering auth headers, real JSON and the `urllib` path.
- **Concurrency** — `test_concurrency.py` fires simultaneous promotions and proves the partial unique
  indexes leave exactly one active version.

## Layout

```
src/agent_registry/
  manifest.py   schema, canonical JSON, sha256
  signing.py    HMAC-SHA256 sign/verify; kid-aware key rotation
  signers.py    signing backends: HMAC, Cosign (Sigstore bundle)
  store/        Postgres access (agents · versions · deployments · promotions ·
                audit · catalogs · policies · webhooks · metrics · decisions · freeze)
  service/      lifecycle rules, gate re-check, signed resolve, policies, freeze, spend
  api/          FastAPI routers (core · runtime · governance · ops) + deps/schemas
  runtime.py    client SDK: verify locally, grant, TTL cache, offline fallback
  grants.py     scope-bound short-lived grants + require_scopes
  admission.py  Kubernetes validating webhook (agent pod → registry)
  policy.py     policy-as-code evaluation
  decisions.py  refusal records (decision_id) and their retrieval
  doctor.py     config, schema and state checks
  crypto.py     webhook secret encryption (Fernet)
  middleware.py body size limit + in-process rate limiting
  observability.py request id, JSON access log, optional OpenTelemetry
  artifacts.py  content-addressed eval artifacts (filesystem + S3)
  gate.py      13 checks over catalogues + optional policy
  eval_result.py     eval evidence: required fields, consistency
  eval_attestation.py signed eval results (canonical hash + signature)
  ui.py         read-only inventory shell
  cli.py        serve, init-db, gate, doctor, cost, explain, freeze, keys, report
tests/          708 tests (unit, Postgres integration, real HTTP, concurrency, examples)
sdk/typescript/ dependency-free client (resolve + grant verification)
ops/            Prometheus alerts, Grafana dashboard, k6 load script, Helm chart
examples/       demo.py, example manifest + eval result
catalogs/       tools.yaml, skills.yaml, servers.yaml, models.yaml, teams.yaml
```

## Status

v0.10.2. The API and schema may still change between minor versions. Issues and design arguments are
welcome — especially about where a registry should *refuse* to be helpful.

## Further reading

- [Why a registry? The argument behind docket](docs/why-docket.md) — the five answers that do not
  hold, what must be true instead, what adoption costs, when not to use it, and how you would know it
  failed
- [Adopting docket without stopping the team](docs/adoption.md) — four stages, each with an exit
  criterion and a rollback
- [What it took to make the contracts hold](docs/building-it.md) — the failure cases each contract was
  built against: signature verification without re-hashing, a `success_rate` with no exam paper, an
  editable audit table, a gate that only ran in CI
- [Threat model](docs/threat-model.md) — what the signatures do and do not protect against
- [Deploying docket](docs/deploy.md) — every install path: Compose, wheels, GHCR image, source,
  Kubernetes (kind and production), the admission webhook, routes and troubleshooting
- [Operations](docs/operations.md) — backups, upgrades, migration discipline
- [Federation](docs/federation.md) — importing MCP servers from an upstream registry without letting
  it approve anything, and what a fingerprint does and does not prove
- [Policy export](docs/policy-export.md) — the grant as Cedar or Rego (and as an AgentCore policy),
  the `context`/`input` contract a gateway must fill, and why a version that is not in force exports a
  deny-everything policy
- [Agent Manifest](docs/agent-manifest.md) — the approved version as a signed v0.2 record, which
  artifacts are bound and which are declared unbound, and why the key is never generated on demand
- [Performance](docs/performance.md) — the numbers, the machine, and the command that produced them
- [agent-runner](https://github.com/ilkerhalil/agent-runner) — the runtime side: resolves this
  registry's signed manifest, dispatches only approved tools (MCP schema hashes included), meters the
  budget, stops on freeze, and attests each run

## License

MIT — see [LICENSE](LICENSE).
