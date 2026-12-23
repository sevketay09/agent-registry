# Changelog

`docket-server` ships to PyPI as well as Docker; it needs a database and a signing key, so the image
and the repository remain the normal way to run it. Versions here track the API contract the SDKs are
pinned to.

## Unreleased

- Freeze scopes: `POST /v1/freezes` freezes one tool, one model or all writes (of one agent or of
  `*` in a tenant); lifting takes two people. `GET /v1/revocations` returns these rows only with
  `?scopes=all`, so older clients are not affected and do not enforce them (migration 031).
  Upgrade every replica before the first scoped freeze: an older server lists them as agent freezes,
  and an older server lists a scoped lift as an agent unfreeze.
- Policy export: `package=qualified` for Rego, `GET /v1/policy-bundle`, catalogue fields
  `untrusted_output` and `reversible` (migration 032), policy rule
  `reversible_write_without_approval_envs` (off by default).
- Eval evidence can be verified with Ed25519 public keys (`EVAL_PUBLIC_KEYS_DIR`); HMAC stays the
  default. `docket gate` now uses the same eval verifier as the server.
- Audit `detail` is part of the transparency leaf of new rows (migration 033); old rows and roots
  are unchanged, and a tree built by 0.8.0–0.10.2 no longer reports `transparency_log_diverged`.
  `archive-audit` writes format `/2`, which `verify-archive` checks row by row against the signed
  root; `/1` archives still verify. Proof for a row that no longer matches its leaf is a 503.
- Needs the sibling `docket-sdk` with `jsonschema` (`uv.lock` refreshed): manifests may carry
  `input_schema` and `limits`, typed in the TypeScript client too.
- Helm chart 0.3.0: migrations run as a hook Job instead of an init container; optional
  PodDisruptionBudget, pod annotations and callers catalogue ConfigMap.
- `attest` accepts `outcome=paused` (a run waiting for an approval) and an optional `attempt` part
  number: parts share the `run_id`, costs add up, and reports count them as one run (migration 030).
- `resolve?version=` issues a grant for an earlier published version. Blocked, retired, withdrawn
  and frozen ones are refused; a superseded one for `max_previous_version_resolve_hours` (default 24).
- Policy rules `require_package_digest` and `require_eval_subject` (both off by default). Evidence
  whose `subject.manifest_hash` names another manifest is always refused.
- Rollback accepts the source version's `manifest_hash` for the carried evidence and audits it
  (migration 029).
- TypeScript client: typed `manifest.package_digest`.
- Needs `docket-sdk` 0.3. Local image build: `docker build --build-context sdk=../agent-registry-sdk .`

## 0.10.2

Documentation-only release; no runtime change. Published so the wheel metadata (which carries
the README) gets the corrected quickstart.

- A fresh clone of the server failed `uv sync --extra dev` because the dev extras resolve
  `docket-sdk` from `../agent-registry-sdk`. The quickstart now shows the sibling clone; tested
  from a real clone through `uv sync`, `init-db`, `doctor` and `demo.py`.
- The endpoint list now names the skills catalogue routes, the signed `agent-manifest` route,
  withdrawing a tool approval, and the GHCR image (`docker pull ghcr.io/ilkerhalil/agent-registry:latest`).

## 0.10.1

- **The UI unfreeze button no longer tries to approve its own request.** With one key the page
  opened a request and immediately confirmed it as the security approver; under the two-person
  rule that is `409 self_approval`, so the operator saw an error and the agent stayed frozen. Now
  the first press only opens (or reuses) the request and says a different security key must
  confirm it; a reused request opened by someone else can be confirmed, and the prompt names
  `requested_by`. The README UI paragraph now describes the same rule.
- **Catalogue reads show what the gate sees.** `GET /v1/catalogs/tools|models|teams|skills|servers`
  (and the Catalogues screen) returned only registry rows, so on a fresh database the page said "No
  tools in the catalogue" while promotion passed against the shipped `catalogs/*.yaml`. They now
  return the effective merge (file baseline + registry override) with `source: "catalog"` or
  `"registry"`; a shipped server's detail and impact include its file tools too. Delete on a
  shared name removes only the registry override, as before.
- **Quickstart:** the `.env` step is shared by the container and source paths (without it
  `docket doctor` stops at `no signing key configured`), and the Status line says 0.10.1 instead of
  0.6.0. The quickstart also no longer claims the migrations create the catalogues — the shipped
  files next to the app do.

## 0.10.0

Phase 4.1 of the gap roadmap: the exported audit file now carries proof of what it was.

- **`docket archive-audit` writes a manifest beside the JSONL** (`audit.manifest.json`):
  `created_at`, `before`, `file`, `file_sha256`, `line_count`, `last_audit_id`, and the signed
  root from `/v1/transparency/root` at that moment (`tree_size`, `root_hash`, `signed_at`,
  `signature`). Previously the command wrote only the JSONL, with nothing tying the file to the
  ledger.
- **`docket verify-archive <file>` (and `--json`)** re-checks the file digest, the file name in
  the manifest, the row count, the last audit id, `tree_size >= line_count`, and the root
  signature with the registry's signing key; any edit to the file or to the manifest exits 2
  with the reason. WORM delivery stays operational — docket produces the evidence, not the
  storage.
- **TypeScript client:** `.github/workflows/publish-npm.yml` (manual dispatch or `npm-v*` tag)
  builds, tests and publishes `@agent-registry/sdk` with provenance once `NPM_TOKEN` is set;
  local build and 13 tests pass, the npm account still needs the token/org.

## 0.9.0

Phase 3 of the gap roadmap: who a run is on behalf of, and the gateway contract that carries it.

- **`subject` on resolve and attest.** Optional `subject_type` (`customer|employee|system`) plus an
  anonymised `subject` — both or neither (`422 subject_pair_incomplete`). Resolve adds them to the
  `version.resolve` audit detail; attest stores them on the new `runtime_attestation.subject_type` /
  `subject` columns (migration 027) and in `version.attest`. A token is never accepted or stored:
  `token` in the attest body (`extra="forbid"`) or in the resolve query
  (`422 token_not_accepted`). Omitting both leaves every byte of the record as it was in 0.8.0;
  the subject is tenant-checked like any other write.
- **Gateway adapter contract** ships in `docket-sdk` 0.2.0 as `docket.gateway.GateCheck`
  (TTL-cached revocations + fail-closed 503, grant/scope check, policy context); the server adds no
  route — it reads the existing `/v1/revocations`. Wiring for LiteLLM, Envoy `ext_authz` and
  Cedar/OPA: `docs/gateway-adapter.md`; runnable example: `examples/gateway_adapter.py`.
- **Token-exchange spike** (`docs/plans/2026-12-18-token-exchange-spike.md`) records the RFC 8693
  question and the two options — A: `act`/`may_act` verification plus mandatory subject, B:
  same-token read-only with write-scope manifests refused. No code until the bank answers.
- SDK pin raised to `docket-sdk>=0.2.0,<0.3`.

## 0.8.0

Closes the first phase of the gap roadmap against the target architecture
(`docs/plans/2026-12-17-architecture-gaps-roadmap.md`): the gate and the exported policy now know
what a tool *does*, not only its name.

- **Tool capability metadata.** `tool_catalog` gains `kind` (`read`/`write`/`egress`), `data_class`
  (`public`/`internal`/`confidential`/`pii`), `production` and `version` (migration
  `025_capability_metadata.sql`); `PUT /v1/catalogs/tools/{name}` accepts them, omitting a field
  keeps the recorded value, an unknown value is `422`. An unknown `kind` is never treated as
  `write`; an unknown `production` counts as production inside a sandbox.
- **`allowed_callers` and `pilot_groups` on the manifest** (SDK). Both optional, both absent from
  the canonical JSON unless written — existing manifest hashes do not move; an empty list is
  rejected instead of silently meaning "nobody". A thirteenth gate check (`callers`) fails a
  manifest that names a caller missing from `catalogs/callers.yaml`; without the field it passes
  with the detail `no allowed_callers declared` so a pass is not read as a restriction.
- **The exported policy carries six of the seven rules.** Rules 2 (level-2 write approval), 3
  (tainted run, write/egress approval), 4 (more than `batch_limit` records → approval) and 7 (pilot
  group) join rule 1 (the tool list) and rule 5 (sandbox never gets a production tool) in both the
  Cedar and the Rego text. "Approval" is `context.approval_ids` containing the tool; the gateway
  fills `context.tainted`, `context.batch_records`, `context.pilot_group`, `context.approval_ids`
  per the contract in `docs/policy-export.md`. `batch_limit` is a query parameter (default 1000)
  and is written into the text. `target=agentcore` still carries only rules 1 and 5 — that language
  has no `when` clause.
- **Model pinning and cloud egress are gate checks.** A model in `model_policy` must be in the
  catalogue with `version` **and** `released_at`; a `rolling: true` entry is refused; a `provider:
  cloud` model needs `cloud_allowed: true` on the manifest. `PUT /v1/catalogs/models/{name}` takes
  `version`, `released_at`, `rolling`. Existing catalogues need the two fields before their next
  promotion — add them in YAML or through the endpoint.
- **Freezing is shared, unfreezing is not.** The owner team's `publisher` key can freeze its own
  agent (`:freeze`); lifting a freeze takes two people: `:request-unfreeze` opens a request, a
  `security` approver confirms with `:unfreeze?request_id=…` (`409 second_approver_required`
  without one, `409 self_approval` for the requester, `409 unfreeze_request_expired` past the TTL,
  `UNFREEZE_REQUEST_TTL_MINUTES`). Tenant-wide freeze stays security-only. CLI:
  `docket unfreeze <agent> --request`, then `--request-id N`. `/ui` opens the request and asks the
  operator to confirm it as the security approver.
- **Approval follows the kind of change.** A promotion is classified by diffing the candidate
  manifest with the active one: `tools`, `skills`, `data_scopes`, `model_policy`, `owner`,
  `tenant`, `human_gate`, `allowed_callers`, `pilot_groups`, `cloud_allowed` changing is an
  *authority* change; only `purpose`, `evals`, `sla`, `retirement`, `version` moving is a *content*
  change. Default is unchanged — approval is required every time; a policy that explicitly sets
  `approvals_on_content_change: false` (and no policy setting `true`) lets a content-only change
  through with an `approval_skipped: content_only` audit record. The promote response and audit
  carry `change_class`.
- **Approvals can be tagged with roles.** `required_approver_roles` maps a changed field to the
  roles the approvers must hold (`{"cloud_allowed": ["security", "compliance"]}`). The approve
  endpoint accepts `publisher`, `security` and `compliance` keys; the approver's roles are stored
  with the approval (`promotion_approval.approver_roles`); a promotion stays pending with
  `missing_roles` until both the count and the roles are satisfied. Role requirements and the
  change diff are computed when the approval is applied, like the approval count.
- **Twelve new semantic tests prove the text runs.** `tests/test_policy_semantics.py` executes
  every rule's allow / deny / approve case in both `opa eval` and `cedar authorize`; the gate
  benchmark still measures 0.070 ms with the extra check.

## 0.7.2

- **The transparency root is O(log n) per request instead of O(n).** `/v1/transparency/root`,
  `/proof` and `/consistency` used to read the whole `audit_event` table and re-hash every row on
  every call — 539.5 ms at 20,000 rows, linear. Complete Merkle subtrees now live in
  `transparency_node` (append-only, trigger-guarded); a request appends only the audit rows the
  tree has not seen (usually none) and folds O(log n) stored nodes: 5.5 ms root, 8.0 ms proof,
  7.2 ms consistency at 20,000 rows (in-process, median; the tree is built once, 2.5 s for 20,000
  rows). The tree shape is unchanged — `tests/test_transparency.py` proves the stored-node tree
  equals the array tree for every leaf and every prefix up to size 33, so old and new roots verify
  each other. The head leaf is re-derived from `audit_event` on every request; a mismatch is
  `503 transparency_log_diverged`. `docs/performance.md` and the README numbers are remeasured.

## 0.7.1

Fixes from an end-to-end review of 0.7.0, each with a test that fails on the old behaviour.

- **`AGENT_MANIFEST_KEY` is the variable that works.** The docs and the 503 message named it, but
  the field is `agent_manifest_key_path`, so pydantic only read `AGENT_MANIFEST_KEY_PATH` and the
  documented name was silently ignored. The field now carries `validation_alias`.
- **`tool_manifest` is no longer filled with invented fields.** The signed record used to say
  `endpoint_id: .../mcp/catalog/prod` for a tool served by `kb-mcp`, `version: <agent version>`, and
  a `description_hash` of the tool *name* — because the lookup did not select `server` or
  `description`. A registry does not record a tool version, permission scope or egress
  destinations, and the spec's `ToolEntry` requires them; a half-filled entry asserts unknowns as
  facts. `tool_manifest` is now declared unbound, like every other surface a registry cannot see.
- **Tenant scoping on list endpoints.** `/v1/decisions`, `/v1/frozen` and `/v1/audit` treated an
  omitted `tenant` as "all tenants": a key with `tenants: ["a","b"]` (no `*`) read both tenants'
  rows while `/v1/spend` correctly answered `422 tenant_required`. All three now use one rule:
  single-tenant key → its tenant, `*` → all, multi-tenant without `*` and no `tenant` → `400
  tenant_required`. `/v1/audit` also gained the tenant filter `/v1/export/audit` already had.
- **Webhook delivery refuses link-local targets and redirects.** Registration and delivery reject
  `169.254.0.0/16` / `fe80::/10` / unspecified / multicast addresses (cloud metadata), and HTTP
  redirects are no longer followed — a 302 was a way past the registered destination. Private
  networks stay allowed on purpose: self-hosted receivers live there. `WEBHOOK_ALLOW_LINK_LOCAL=true`
  opts out; both limits are in `docs/threat-model.md` §10.
- **`docket verify-manifest` reports the spec's verdict, not just the signature.** The helper now runs
  `verify_manifest` and returns `result` (`INCOMPLETE` for a composition-only record, `EXPIRED` /
  `REVOKED` otherwise); `verified` is false for anything outside `VALID`/`INCOMPLETE`. An expired
  manifest with a perfectly good signature used to report `verified: true`.
- **Artifact keys are checked as hex, not just as 64 characters.** `../` fits in 64 characters; the
  filesystem and S3 paths now refuse any digest outside `[0-9a-f]`.
- **The stale docstrings are corrected**: `gate.py` says twelve checks (it was "nine"), the
  transparency module describes the consistency proof it implements instead of calling it out of
  scope, and `docs/policy-export.md` finally has the AgentCore section — including the limit that the
  AgentCore policy is tool-level, not agent-level, when a gateway serves several agents.
- **One catalogue row no longer hides the versioned catalogues.** `load_catalog_data` dropped the
  YAML files entirely as soon as the database held any tool, model or team — after the first tool
  approval every promotion failed with `team not defined` / `models: missing` until the whole
  catalogue was re-entered. The registry now overlays the files by name, record by record.

## 0.7.0

Two ways to hand the decision to someone who is not docket.

- **Agent Manifest v0.2 export.** `GET …/versions/{semver}/agent-manifest` (and `docket
  export-manifest`) signs the in-force version as a COSE_Sign1 document with `profile:
  "composition-only"`. `policy_bundle` is bound to the exported Cedar hash; `tool_manifest` is bound
  only when every tool has a schema in the catalogue, and everything a registry cannot see is named
  in `unbound_artifacts` rather than invented. A version that is not in force is refused with 409 —
  a signed record outlives the grant. Keys come from `docket keygen`; without one the endpoint says
  so (503) instead of generating a key per request. Signing and verification use the reference
  implementation (`agent-manifest`), and CI verifies our output with its `manifest verify`.
- **`target=agentcore` policy export.** The same grant as an Amazon Bedrock AgentCore Policy:
  `AgentCore::Action::"<Target>___<tool>"`, resource pinned to one gateway ARN, `principal`
  unconstrained because the gateway's authorizer owns caller identity. Tested by running
  `cedar authorize` on both targets — the decision, not the shape.

## 0.6.1

Two things the export and the console were wrong about.

- **The exported policy is now executed in CI**, not pattern-matched: `opa eval` runs the Rego and
  `cedar authorize` runs the Cedar, asserting the decision for the declared call, an undeclared tool,
  a missing scope, another version, another tenant, another `env`, and a version that is not in force.
  `tests/test_policy_semantics.py` skips (loudly, with `-rs`) when a binary is missing.
- **`/ui` told pending and revoked apart.** The servers table labelled everything that was not
  `approved` as "frozen" and had no `source` column, so a federated row looked hand-registered. It
  now shows `pending`/`revoked` and where the row came from (`manual` when source is NULL).
- `fetch_registry` drops entries that are not objects; before, a junk entry would reach `describe()`
  and raise `AttributeError` instead of being skipped.

## 0.6.0

The interop round, under the version it should have shipped as. Code is identical to 0.5.1: three new
capabilities (federation, policy export, IdP claim paths) plus the two fixes they pulled in. Semver
calls that a minor; cutting it as 0.5.0 and then 0.5.1 implied patches, which it never was.

- `docket import-mcp` — reads the official MCP Registry API or a `server.json`; every row lands
  `pending`; re-sync never resurrects `revoked` or silently keeps an approval on changed content.
- `GET /v1/agents/{tenant}/{name}/versions/{semver}/policy?format=cedar|rego` — the grant as a policy
  a gateway can enforce, `policy_hash` pinnable, deny-everything when the version is not in force.
- `GET /v1/catalogs/servers/{name:path}/impact` — the tools and active versions attached to a server,
  asked before revoking one; `{name:path}` so namespaced MCP names are addressable at all.
- OIDC claim paths (`realm_access.roles`, `org.tenants`), JWKS TTL/timeout, and a `docket doctor`
  finding that calls the IdP.

## 0.5.1

A federated server could not be approved, because its name contains a slash.

- **`{name:path}` on the server routes.** MCP registry names are namespaced (`io.github.user/name`).
  `%2F` is decoded before routing, so `PUT /v1/catalogs/servers/io.github.example%2Fclaims-kb`
  matched nothing and returned 404 — `import-mcp` wrote rows the API could not approve. PUT, GET and
  DELETE now accept a slash in the name.
- **`GET /v1/catalogs/servers/{name}/impact`** — which tools name this server, and which active
  versions declare those tools. The question to ask before revoking an imported server.
- `read_file` returns dicts only; a `server.json` array with a non-object entry no longer reaches the
  mapper.

## 0.5.0

The interop round: a catalogue that can be fed from outside, a grant that can be enforced outside,
and OIDC that speaks the dialects identity providers actually use.

- **`docket import-mcp`** — reads the official MCP Registry API (`/v0/servers`, cursor-paged) or a
  `server.json`, and writes `mcp_server` rows as **`pending`**. The gate accepts only `approved`, so a
  federated catalogue cannot approve itself. A re-sync never resurrects a `revoked` server; a changed
  fingerprint on an approved one is reported as `approved_untouched`, not silently re-approved.
  `sql/022_mcp_federation.sql` adds the `pending` status plus `source`/`source_url`/`imported_at`.
- **`GET /v1/agents/{tenant}/{name}/versions/{semver}/policy?format=cedar|rego`** — the manifest's
  capability as a policy for a gateway. Deterministic text, `policy_hash` pinnable in CI, and
  `forbid (principal, action, resource);` when the version is not in force. Audited as
  `policy.export`.
- **OIDC claim mapping** — `OIDC_ROLES_CLAIM` / `OIDC_TENANTS_CLAIM` accept dotted paths
  (`realm_access.roles`, `org.tenants`), and `docket doctor` now checks the JWKS endpoint, its key
  count and the configured claim names before traffic does.
- New gate message: a tool on a `pending` server fails as "which is pending approval", not as a
  generic status.

## 0.4.0

The skill round: a manifest can declare the packaged capabilities it uses, and the gate checks them
the way it checks tools.

- **`skills:` in the manifest** (`docket-sdk` 0.1.2). Empty `skills` stays out of `canonical_json`,
  so every manifest written before this release keeps its hash and its signature.
- **Two new gate checks — `skills` and `skill_scopes`** (ten → twelve). A skill the catalogue does not
  have fails by name; a skill whose `required_scopes` the manifest did not declare fails with
  `branch-router needs branches:write`. A catalogue entry with no `required_scopes` is not free.
- **`/v1/catalogs/skills`** (PUT/GET/DELETE, publisher or security; delete needs security) and
  `GET /v1/catalogs/{skills}/{name}/impact` — "who declares this skill" before you delete it.
- `catalogs/skills.yaml` ships in the wheel, `load_catalog_data` carries the registry's rows, and the
  UI's Catalogs tab grew a Skills table.
- `sql/021_skill_catalog.sql`: `docket init-db` creates `skill_catalog`; nothing is created by hand.

## 0.3.0

The MCP round: approval now covers a tool's schema, its server and its scopes, and the gate enforces
the server link.

- **An approval must say what it grants.** `PUT /v1/catalogs/tools/{name}` with a `schema_hash` and no
  `required_scopes` is `422 approval_incomplete`; the versioned catalogue can fill the gap for rows
  approved before the rule existed, but a tool that declares nothing anywhere fails closed.
- **New check `tool_server` (the tenth).** A tool whose catalogued MCP server is unregistered or
  revoked fails promotion, and `docket gate` says so by name.
- **MCP servers are objects.** `/v1/catalogs/servers` (PUT/GET/DELETE) records transport, endpoint,
  fingerprint and status; a tool naming an unregistered server is `422 unknown_server`.
- **Schema observations.** `POST /v1/catalogs/tools/{name}/observations` records what a runtime read,
  compares it to the approval, writes `tool.schema_drift` to the audit trail and returns `drifted`;
  `GET /v1/catalogs/tools` and the UI show the approved hash next to the observed one.
- `catalogs/servers.yaml` ships in the wheel, so a CI gate and a promotion read the same server list.

## 0.2.1

First release of `docket-server` on PyPI, and the reason it could not ship earlier: the wheel carried
no schema and no catalogs, so `docket init-db` failed for anyone who installed instead of cloning.

- `force-include` puts `sql/` and `catalogs/` inside the package; `db.schema_dir()` and
  `gate.catalogs_dir()` prefer the repo layout and fall back to the packaged copy, so the same code
  serves a clone and a `pip install`.
- A test asserts both the runtime lookup and the `force-include` lines — the failure only shows up
  after an install, where no test would ever reach it.
- The dependency is pinned (`docket-sdk>=0.1.1,<0.2`) instead of an unpinned name.
- Example eval evidence names the harness that ships (`docket-evalkit-0.1.1`) rather than a version
  that never existed.
- The quickstart's container path is verified end to end: `docker compose up -d --build` after
  generating a signing key, then `/healthz`, `/ui`, `docket doctor` and a resolve whose manifest hash
  and HMAC both check out.

## 0.2.0

The release where the registry became something an operator can hold.

- **`/ui`** — a page served by the API process itself: overview, one agent, frozen, refusals, audit,
  spend. No build step, no dependency, no embedded data; the browser calls the same endpoints with
  your key, and the page keeps it in `sessionStorage`. Read-only except freeze/unfreeze.
- **Read endpoints for one agent** — `GET /v1/agents/{tenant}/{name}` and its `/versions`,
  `/deployments`, `/promotions` twins, behind the `publisher` and `security` roles.
- **`docket agent <tenant>/<name>`** — the same answer in a terminal, `--json` for scripts.
- **Tenant-wide freeze** — freezing `tenant/*` stops every agent in it, and the SDK honours it in its
  revocation cache instead of waiting for the TTL.
- **`docket doctor`** — one command that checks the database, the schema version, the signing key and
  the policy document, and says which one is wrong.
- **Spend** — per-agent and per-tenant cost from the usage records, with aborted runs counted
  separately so a cheap run that failed is not mistaken for a cheap run that worked.
- **Refusals carry a `decision_id`** — including the ones raised by the wrong role, so "I pressed the
  button and nothing happened" has an answer.

## 0.1.0

First shape of the control plane: agents, versions, promotions, deployments, signed resolve, the
eight-check gate, the audit ledger and the freeze switch.
