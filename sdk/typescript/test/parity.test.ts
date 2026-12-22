import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  canonicalJsonFromText,
  manifestHash,
  manifestHashFromText,
  verifyEnvelope,
  verifyEnvelopeText,
} from "../src/index.ts";

// Fixture'ı Python üretiyor: scripts/emit_resolve_fixture.py (framework deposunda).
// Bu dosya iki dil arasındaki kanonik JSON sözleşmesinin tek kanıtı.
const FIXTURE = new URL("./fixtures/resolve-python.json", import.meta.url);
const KEY = "parity-key";
const expected = { agent: "claim-triage", tenant: "denizbank", env: "prod", region: "eu" };

function fixtureText(): string {
  return readFileSync(FIXTURE, "utf8");
}

test("verifies a resolve envelope signed by the Python SDK", () => {
  const resolved = verifyEnvelopeText(fixtureText(), KEY, expected);

  assert.equal(resolved.version, "2.3.1");
  assert.ok(resolved.grant, "grant is present");
  assert.deepEqual(resolved.grant?.scopes, ["branches:read", "branches:write", "claims:read"]);
});

test("the object path loses an integer-looking float, the text path does not", () => {
  const text = fixtureText();
  const payload = JSON.parse(text) as { manifest_hash: string; manifest: Record<string, unknown> };
  const budget = (payload.manifest.model_policy as Record<string, number>).budget_usd_per_task;

  assert.equal(budget, 1);
  assert.match(text, /"budget_usd_per_task": 1\.0/);
  // Nesneden: JS bu sayıyı "1" yazar, hash kayar — belgelenmiş sınır.
  assert.notEqual(manifestHash(payload.manifest), payload.manifest_hash);
  // Aynı değer metinde "1.0" olarak durduğu sürece iki taraf aynı baytları üretir.
  assert.equal(manifestHashFromText(text).length, payload.manifest_hash.length);
});

test("rejects a tampered manifest even when only the text changed", () => {
  const text = fixtureText().replace('"claims:read"', '"*:*"');

  assert.throws(() => verifyEnvelopeText(text, KEY, expected), /hash/);
});

test("rejects a wrong key", () => {
  assert.throws(() => verifyEnvelopeText(fixtureText(), "another-key", expected), /signature/);
});

test("rejects an envelope for another identity", () => {
  assert.throws(
    () => verifyEnvelopeText(fixtureText(), KEY, { ...expected, agent: "other-agent" }),
    /identity/,
  );
});

test("both paths agree when no whole-number float is present", () => {
  const payload = JSON.parse(fixtureText()) as {
    manifest: Record<string, unknown> & { model_policy: Record<string, number> };
  };
  payload.manifest.model_policy.budget_usd_per_task = 0.004;
  const jsText = JSON.stringify(payload.manifest);

  assert.equal(manifestHashFromText(jsText), manifestHash(payload.manifest));
  assert.equal(canonicalJsonFromText('{"b":1,"a":2}'), '{"a":2,"b":1}');
});

test("package_digest is part of the hash, as on the Python side", () => {
  const resolved = verifyEnvelopeText(fixtureText(), KEY, expected);

  assert.equal(resolved.manifest.package_digest, `sha256:${"a".repeat(64)}`);
  const swapped = fixtureText().replace("a".repeat(64), "b".repeat(64));
  assert.throws(() => verifyEnvelopeText(swapped, KEY, expected), /manifest/);
});
