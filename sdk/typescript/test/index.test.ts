import assert from "node:assert/strict";
import test from "node:test";

import {
  buildSignedPayload,
  canonicalJson,
  issueGrant,
  manifestHash,
  signBody,
  verifyEnvelope,
  verifyGrant,
} from "../src/index.ts";

const KEY = "test-signing-key";
const manifest: Record<string, unknown> = {
  agent: "claim-triage",
  version: "2.3.1",
  owner: "hasar-operasyon",
  tenant: "denizbank",
  purpose: "Hasar ihbarini branşa yonlendirir",
  model_policy: {
    primary: "small-classifier",
    escalate_to: "large-reasoner",
    budget_usd_per_task: 0.004,
    max_latency_p95_ms: 2500,
  },
  tools: ["policy_lookup", "claim_read", "branch_assign"],
  data_scopes: ["claims:read", "branches:read", "branches:write"],
  evals: {
    suite: "claim-triage-v4",
    min_success_rate: 0.92,
    must_pass: ["regression-core"],
  },
  human_gate: "tutar > 50.000 TL ise onay",
  sla: { availability: 99.5, fallback: "insan kuyrugu" },
};

const expected = {
  agent: "claim-triage",
  tenant: "denizbank",
  env: "prod",
  region: "eu",
};

function envelope(expiresIn = 300, model: Record<string, unknown> = manifest) {
  const expiresAt = new Date(Date.now() + expiresIn * 1000).toISOString();
  const hash = manifestHash(model);
  const body = buildSignedPayload({
    agent: "claim-triage",
    tenant: "denizbank",
    version: "2.3.1",
    env: "prod",
    manifestHash: hash,
    expiresAt,
    region: "eu",
  });
  const grant = issueGrant({
    agent: "claim-triage",
    tenant: "denizbank",
    version: "2.3.1",
    env: "prod",
    scopes: manifest.data_scopes as string[],
    audience: manifest.tools as string[],
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    key: KEY,
    kid: "k1",
  });
  return {
    agent: "claim-triage",
    tenant: "denizbank",
    version: "2.3.1",
    env: "prod",
    region: "eu",
    manifest: model,
    manifest_hash: hash,
    signature: signBody(body, KEY, "k1"),
    expires_at: expiresAt,
    grant,
  };
}

test("canonical json ignores key order", () => {
  assert.equal(canonicalJson({ b: 1, a: 2 }), canonicalJson({ a: 2, b: 1 }));
});

test("verifies a valid envelope", () => {
  const resolved = verifyEnvelope(envelope(), KEY, expected);

  assert.equal(resolved.version, "2.3.1");
  assert.deepEqual(resolved.grant?.scopes, [...(manifest.data_scopes as string[])].sort());
});

test("rejects a tampered manifest", () => {
  const payload = envelope();
  payload.manifest = { ...manifest, data_scopes: ["*:*"] };

  assert.throws(() => verifyEnvelope(payload, KEY, expected), /hash/);
});

test("rejects a wrong key", () => {
  assert.throws(() => verifyEnvelope(envelope(), "another-key", expected), /signature/);
});

test("rejects an expired envelope", () => {
  assert.throws(() => verifyEnvelope(envelope(-10), KEY, expected), /expired/);
});

test("rejects a grant for another audience", () => {
  const payload = envelope();
  const claims = verifyGrant(payload.grant.token, KEY);

  assert.deepEqual(claims.audience, [...(manifest.tools as string[])].sort());
  assert.throws(() => verifyGrant(payload.grant.token, KEY, "another-tool"), /audience/);
});

test("rejects a manifest for another agent", () => {
  const other = { ...manifest, agent: "other-agent" };
  const payload = envelope(300, other);

  assert.throws(() => verifyEnvelope(payload, KEY, expected), /identity/);
});

// Same manifest and hash as agent-registry-sdk/tests/test_run_contract.py.
const RUN_CONTRACT_HASH = "sha256:bdf05c2c31c7de249834d337f8f7cd29fe4e8cbae732a66677e46ae9c2ef8684";

test("input_schema and limits are hashed as on the Python side", () => {
  const model = {
    "agent": "claim-triage",
    "version": "2.3.1",
    "owner": "hasar-operasyon",
    "tenant": "denizbank",
    "purpose": "Hasar ihbarını branşa ve uzmanlığa yönlendirir",
    "model_policy": {
      "primary": "small-classifier",
      "budget_usd_per_task": 0.25,
      "max_latency_p95_ms": 1500
    },
    "tools": [
      "policy_lookup",
      "claim_read",
      "branch_assign"
    ],
    "data_scopes": [
      "claims:read",
      "branches:read",
      "branches:write"
    ],
    "evals": {
      "suite": "triage",
      "min_success_rate": 0.9,
      "must_pass": [
        "regression-core"
      ]
    },
    "input_schema": {
      "type": "object",
      "required": [
        "ticket"
      ],
      "additionalProperties": false,
      "properties": {
        "ticket": {
          "type": "string",
          "pattern": "^T-[0-9]+$",
          "description": "bilet numarası"
        },
        "amount": {
          "type": "number",
          "exclusiveMinimum": 0
        },
        "tags": {
          "type": "array",
          "items": {
            "$ref": "#/$defs/tag"
          },
          "maxItems": 5
        }
      },
      "$defs": {
        "tag": {
          "enum": [
            "a",
            "b",
            null
          ]
        }
      }
    },
    "limits": {
      "max_seconds": 120,
      "max_steps": 10
    },
    "sla": {
      "availability": 99.5,
      "fallback": "queue-for-human"
    }
  };

  assert.equal(manifestHash(model), RUN_CONTRACT_HASH);
  assert.equal(manifestHash({ ...model, input_schema: null, limits: undefined }) === RUN_CONTRACT_HASH, false);
  assert.equal(
    manifestHash({ ...model, limits: { ...model.limits, max_steps: 11 } }) === RUN_CONTRACT_HASH,
    false,
  );
});
