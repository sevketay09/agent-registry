# Policy export — the grant, in a language a gateway can run

docket is not a gateway. It does not sit on the request path; it decides whether a version may be
promoted and hands the agent a signed grant. That is the honest design, and it is also the honest
limit: enforcing the grant is the caller's job.

This page closes most of that gap without pretending to be a proxy. `docket` will render the
capability the manifest declares as a policy in **Cedar** or **Rego**, so the same decision can be
enforced by whatever already sits in front of the tool call: ToolHive's Cedar rules, agentgateway's
CEL/policy hooks, an Envoy `ext_authz` filter talking to OPA.

## The endpoint

```
GET /v1/agents/{tenant}/{name}/versions/{semver}/policy?format=cedar|rego&env=prod&region=default
    [&batch_limit=1000][&package=qualified]
GET /v1/policy-bundle?env=prod&format=cedar|rego[&tenant=][&region=][&batch_limit=1000]
```

```json
{
  "format": "cedar",
  "agent": "claim-triage",
  "version": "2.3.1",
  "tenant": "denizbank",
  "env": "prod",
  "in_force": true,
  "manifest_hash": "sha256:…",
  "policy": "// docket: claim-triage@2.3.1 …",
  "policy_hash": "sha256:…"
}
```

`policy_hash` is the SHA-256 of the policy text. Pin it in CI the way you pin the manifest hash: if
the manifest changes, the policy changes, and the pin moves with it.

`package=qualified` (Rego only) names the package
`docket.by_version["<tenant>"]["<agent>"]["<version>"]` and adds that path as `package` in the
response. Use it when one OPA holds more than one version or tenant: the default
`docket.<agent>` package collides. Query
`data.docket.by_version["acme"]["claim-triage"]["2.3.1"].allow`.

`/v1/policy-bundle` returns `{env, region, tenant, format, count, bundle_hash, policies}`: one entry
(the single-export response) for every version running in `env`, canary and draining ones included.
Its Rego packages are always qualified. A freeze is not part of the text (rule 6), and a version that
left the environment is simply absent: replace the whole set, do not merge into it.

## Cedar

```cedar
// docket: claim-triage@2.3.1 — generated from the manifest, do not edit by hand.
// Wire it into a Cedar-compatible gateway (ToolHive, AVP) as a policy set.
permit (
  principal == Docket::Agent::"claim-triage",
  action in [Docket::Action::"branch_assign", Docket::Action::"claim_read", Docket::Action::"policy_lookup"],
  resource == Docket::Tenant::"denizbank"
) when {
  context.env == "prod" &&
  context.version == "2.3.1" &&
  context.scopes.contains("branches:read") &&
  context.scopes.contains("branches:write") &&
  context.scopes.contains("claims:read") &&
  (
    (action != Docket::Action::"branch_assign" || !(context has tainted) || !context.tainted || (context has approval_ids && context.approval_ids.contains("branch_assign")))
    && (action != Docket::Action::"branch_assign" || !(context has batch_records) || context.batch_records <= 1000 || (context has approval_ids && context.approval_ids.contains("branch_assign")))
    && (action != Docket::Action::"claim_read" || !(context has batch_records) || context.batch_records <= 1000 || (context has approval_ids && context.approval_ids.contains("claim_read")))
    && (action != Docket::Action::"policy_lookup" || !(context has batch_records) || context.batch_records <= 1000 || (context has approval_ids && context.approval_ids.contains("policy_lookup")))
  )
};
```

The `context` contract the gateway has to fill:

| key | meaning |
|---|---|
| `context.env` | the deployment environment the call is made in |
| `context.version` | the agent version actually running (from the grant, not from a header) |
| `context.scopes` | the scopes the grant carries, as a set |
| `context.tainted` | optional; the run has read untrusted content (rule 3) |
| `context.batch_records` | optional; rows the call would touch (rule 4) |
| `context.pilot_group` | required **only when the manifest declares `pilot_groups`** (rule 7) |
| `context.approval_ids` | optional; tool names for which a human approval was obtained (rules 2, 3, 4) |

"Optional" means: the clause is written so that a missing key does not block the call — `!(context
has tainted)` is true when the gateway never sent it. `pilot_group` is the exception on purpose: an
absent key makes the policy inapplicable, which is deny.

## Rego

```rego
package docket.claim_triage

# claim-triage@2.3.1 — generated from the manifest, do not edit by hand.

default allow := false

allow if {
	input.action.operation == "invoke_tool"
	input.subject.agent == "claim-triage"
	input.subject.version == "2.3.1"
	input.subject.tenant == "denizbank"
	input.context.env == "prod"
	input.action.tool in {"branch_assign", "claim_read", "policy_lookup"}
	every scope in {"branches:read", "branches:write", "claims:read"} {
		scope in input.subject.scopes
	}
	not tainted_without_approval
	not bulk_without_approval
}

tainted_without_approval if {
	input.context.tainted == true
	input.action.tool in {"branch_assign"}
	not approval_for_tool
}

bulk_without_approval if {
	input.context.batch_records > 1000
	not approval_for_tool
}

approval_for_tool if {
	some approved in input.context.approval_ids
	approved == input.action.tool
}
```

Input contract: `input.subject.{agent,version,tenant,scopes}`, `input.action.{operation,tool}`,
`input.context.{env,tainted,batch_records,pilot_group,approval_ids}`.

## The seven rules

The target architecture numbers seven policy rules. Five of them can be expressed as a policy over a
tool call; one is the manifest's tool list itself; one is the kill switch. All of them are in the
export — the ones that need runtime facts read them from `context`.

| # | Rule | In the export |
|---|---|---|
| 1 | tool not in the manifest → deny | the `action in [...]` list (and Rego's tool set) |
| 2 | level-2 agent writing → approval | write tools (`tool_catalog.kind = 'write'`) need `approval_ids` when the agent's `criticality` is `high` or `level2` |
| 3 | tainted run writing/egressing → approval | `kind` `write`/`egress` tools require `approval_ids` while `context.tainted == true` |
| 4 | one call touching > `batch_limit` records → approval | every tool requires `approval_ids` while `context.batch_records > batch_limit` |
| 5 | sandbox calling a production tool → deny | in `env=sandbox` the policy lists only tools declared `production: false`; unknown is treated as production |
| 6 | agent under freeze → deny | **not in this text**: the `:freeze` switch, `resolve` 423 and the SDK's revocation check (tool, model and write freezes: `/v1/freezes`) |
| 7 | pilot-stage agent used outside its pilot group → deny | when the manifest declares `pilot_groups`, the call must carry a matching `context.pilot_group` |

"Approval" in a policy engine can only mean one thing: without proof the call is denied. The gateway
obtains the approval (BPM, four-eyes, whatever the bank runs), passes the sanctioned tool names in
`context.approval_ids`, and the policy lets that one call through. Who approved what is not the
policy's record — the `decisions` and `audit_event` tables are.

The thresholds and labels come from catalogue metadata, not from the manifest: `kind`, `production`
and `data_class` on the tool (`PUT /v1/catalogs/tools/{name}`). An unknown `kind` is never treated as
`write`; an unknown `production` is treated as production inside a sandbox. Rule 2 maps the
criticality names `high` and `level2` (see `WRITE_APPROVAL_CRITICALITIES` in
`src/agent_registry/service/policy_export.py`); rule 4's default threshold is 1000 and is overridable
per request with `batch_limit` — the value is written into the policy text, so it moves `policy_hash`.

Rule 3 has one opt-out. The catalogue can mark a tool `reversible: true`, and a policy rule
`reversible_write_without_approval_envs: ["sandbox"]` (`PUT /v1/policies/{name}`) then lets a
reversible `write` run without the rule 3 approval in those environments; egress and rules 2 and 4
are unaffected. It is off by default, and when several policies set it every one of them must list
the environment. The policy text notes each skipped tool, so `policy_hash` moves only when something
is skipped. `untrusted_output: true` in the catalogue is data for the caller: it is what should set
`context.tainted`.

## What "not in force" means

If the version is not `active`, or there is no active deployment in the requested `env`, the export
is a policy that permits **nothing**:

```cedar
// docket: claim-triage@2.3.1 is not in force — no active deployment in staging
forbid (principal, action, resource);
```

The alternative — exporting the manifest's permissions anyway — would let a stale pipeline copy keep
granting yesterday's access. A deny-all policy fails closed, and `in_force: false` says why.

## Is the text actually correct?

`tests/test_policy_semantics.py` runs both policies through their real evaluators — `opa eval` for
Rego, `cedar authorize` for Cedar — and asserts the decision, not the shape: the declared call is
allowed, an undeclared tool is refused, a missing scope is refused, a wrong version, tenant or `env`
is refused, and rules 2, 3, 4, 5 and 7 each have an allow / deny / approve case in both languages.
Without `opa` or `cedar` installed those tests skip; CI installs both. CI installs both binaries, so the exported text is executed on every push. Without
that test the generator could emit a policy that reads well and denies everything.

## Amazon Bedrock AgentCore Policy (`target=agentcore`)

```http
GET …/versions/2.3.1/policy?format=cedar&target=agentcore&gateway_arn=arn:aws:bedrock-agentcore:…
```

The same grant in the shape AgentCore Policy accepts: `AgentCore::Action::"<Target>___<tool>"` for each
declared tool, `resource == AgentCore::Gateway::"<arn>"` pinned to one gateway, `permit (principal, …)`
with **no** `when` clause. `principal` is deliberately unconstrained: the gateway's JWT authorizer owns
caller identity, and the scope condition was already checked at promotion — re-deriving it inside the
gateway would assert something nobody measured there.

AgentCore's policy language has no `when` clause over a context record, so `target=agentcore` carries
only rules 1 and 5 (the tool list, already filtered for `env=sandbox`); rules 2, 3, 4 and 7 stay in the
docket-format Cedar/Rego export.

**The trade this makes:** the export is *tool-level, not agent-level*. If one AgentCore gateway serves
several agents, any caller the gateway admits can use the tools listed in this policy, whatever agent
the grant was issued to. Keep a gateway to one agent, or add a `principal` clause yourself from your
authorizer's subject claim. `format=rego&target=agentcore` and a missing `gateway_arn` are both `422`
(`unsupported_policy_target`, `gateway_arn_required`).

## What this does not do

- It does not run the policy. docket has no evaluator; OPA and Cedar do.
- It does not know your resource hierarchy. `resource == Docket::Tenant::"…"` is the shape docket
  knows; a gateway with per-document resources has to map its own identifiers.
- It does not replace the grant. The signed grant is still what the agent presents; the exported
  policy is what a gateway can check without calling docket.
- It does not cover non-tool actions. A workflow that writes to a database through a non-MCP path is
  outside every check in this repository.
