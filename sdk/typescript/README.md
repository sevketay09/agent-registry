# @agent-registry/sdk

Verify signed `resolve` responses from the [docket](https://github.com/ilkerhalil/agent-registry)
agent registry, in Node 20+. No dependencies.

The registry is the only place that decides which version of an agent is live, and it signs its
answer. Verifying that answer locally is the whole job: a runtime that trusts the response body
without checking it has the same guarantees as one that fetched a JSON file over plain HTTP.

```ts
import { AgentRegistryClient } from "@agent-registry/sdk";

const client = new AgentRegistryClient({
  baseUrl: "https://registry.internal",
  apiKey: process.env.REGISTRY_API_KEY!,
  signingKey: process.env.REGISTRY_SIGNING_KEY!,
  tenant: "denizbank",
});

const agent = await client.resolve("claim-triage"); // verifies before returning
console.log(agent.version, agent.manifest.data_scopes, agent.grant?.scopes);
```

`resolve` throws rather than returning an unverified agent. It checks, in this order:

1. the response is for the agent, tenant, env and region you asked for,
2. the `manifest` matches the `manifest_hash` the registry signed,
3. the HMAC signature over the signed body,
4. `expires_at` has not passed,
5. the grant belongs to this agent/version, its scopes equal the manifest's `data_scopes`, and its
   audience equals the manifest's `tools`.

## Why the manifest hash is taken from the raw text

The registry hashes the manifest in Python with `json.dumps(..., sort_keys=True, exclude_none=True)`.
Python distinguishes `2500` (int, written `2500`) from `1.0` (float, written `1.0`); JavaScript has one
number type, so `JSON.parse` collapses both to `1`. Re-serialising with `JSON.stringify` would produce
`1` where the registry wrote `1.0` and every signature would fail for a manifest whose budget is a
whole number.

`verifyEnvelopeText` therefore parses the response text itself, keeps number literals untouched and
drops nulls — byte-identical to the Python side. `verifyEnvelope` (object input) is still exported for
callers that already have a parsed body; it is exact for every manifest without a whole-number float,
and the client uses the text path.

The contract is pinned by a fixture the Python SDK generates
(`test/fixtures/resolve-python.json`, produced by `scripts/emit_resolve_fixture.py` in the server
repository). One side regenerates it, both sides verify it.

`resolved.manifest.package_digest` is typed and covered by the manifest hash, so a swapped digest
fails verification.

## API

- `new AgentRegistryClient({baseUrl, apiKey, signingKey, tenant, region?})` — `resolve(name, {env?, region?, routingKey?})`.
- `verifyEnvelopeText(text, signingKey, expected)` / `verifyEnvelope(envelope, signingKey, expected)`.
- `manifestHash(manifest)` / `manifestHashFromText(text)` / `canonicalJson(value)`.
- `buildSignedPayload({...})`, `signBody(body, key, kid?)`, `verifySignature(body, signature, key)`.
- `issueGrant({...})`, `verifyGrant(token, key, audience?)` — for tests and for tooling that mints
  grants itself.

## Scope

Verification only. This package does not run agents, call models or talk MCP; the data plane is
[`agent-runner`](https://pypi.org/project/docket-runner/) (Python). If you need one runtime for both
languages, keep `resolve` in the runtime that owns the tools and treat this SDK as the client that
proves the answer is authentic.

MIT.
