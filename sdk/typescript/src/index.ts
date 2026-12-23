/**
 * Minimal Agent Registry client.
 *
 * Verifies the signed resolve envelope locally: manifest hash, signature, expiry,
 * identity binding and the scope grant. No dependencies; Node 22+.
 */

import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";

export interface Grant {
  token: string;
  scopes: string[];
  expires_at: string;
}

export interface GrantClaims {
  agent: string;
  tenant: string;
  version: string;
  env: string;
  scopes: string[];
  audience: string[];
  expires_at: string;
}

/** The signed manifest. Only the fields a runtime reads by name are typed. */
export interface AgentManifest extends Record<string, unknown> {
  /** `sha256:<64 hex>` of the agent package; part of the manifest hash when present. */
  package_digest?: string;
  /** @deprecated old name of `package_digest`; equal to it when both are set. */
  content_digest?: string;
  /** JSON Schema (Draft 2020-12) of a run's input; part of the manifest hash when present. */
  input_schema?: Record<string, unknown>;
  /** Upper bounds of one run; they can only lower the platform's limits. */
  limits?: { max_seconds?: number; max_steps?: number };
}

export interface ResolveEnvelope {
  agent: string;
  tenant: string;
  version: string;
  env: string;
  region?: string;
  manifest: AgentManifest;
  manifest_hash: string;
  signature: string;
  expires_at: string;
  grant?: Grant;
}

export interface ResolvedAgent extends ResolveEnvelope {
  manifest: AgentManifest;
}

export interface ExpectedIdentity {
  agent: string;
  tenant: string;
  env: string;
  region?: string;
}

function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

/**
 * Python'un `repr(float)` biçimi — ama yalnız tam sayı olmayan değerler için.
 *
 * Kanonik JSON Python tarafında `json.dumps` ile üretiliyor. JS'te tek bir sayı
 * tipi olduğu için iki yönlü bir uyum sorunu var:
 *   - `2500` (Python int) → "2500" istenir; `toFixed(1)` "2500.0" yazar ve hash kayar.
 *   - `1e-7` (Python float) → "1e-07" istenir; `String` "1e-7" yazar.
 * Bu yüzden tam sayılar olduğu gibi, küçük/büyük ondalıklar Python'un eşikleriyle
 * (|x| < 1e-4 veya >= 1e16 → üs, en az iki hane) yazılır.
 *
 * Kalan tek belirsizlik: bütün değerli bir *float* alan (`budget_usd_per_task: 1.0`).
 * JSON'da bu bilgi kaybolur; kesin sonuç için `manifestHashFromText` kullanın.
 */
function pythonNumber(value: number): string {
  if (Number.isNaN(value)) return "NaN";
  if (value === Infinity) return "Infinity";
  if (value === -Infinity) return "-Infinity";
  if (Number.isInteger(value)) return String(value);

  const magnitude = Math.abs(value);
  if (magnitude !== 0 && (magnitude < 1e-4 || magnitude >= 1e16)) {
    const [mantissa, exponent = "+0"] = value.toExponential().split("e");
    const sign = exponent.startsWith("-") ? "-" : "+";
    const digits = exponent.replace(/^[+-]/, "").padStart(2, "0");
    return `${mantissa}e${sign}${digits}`;
  }
  return String(value);
}

export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  if (typeof value === "number") {
    return pythonNumber(value);
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((key) => record[key] !== undefined)
      .sort();
    return `{${keys
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

function stripNulls(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => stripNulls(item));
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(record)) {
      if (item !== null && item !== undefined) {
        out[key] = stripNulls(item);
      }
    }
    return out;
  }
  return value;
}

export function manifestHash(manifest: Record<string, unknown>): string {
  return `sha256:${sha256Hex(canonicalJson(stripNulls(manifest)))}`;
}

export function buildSignedPayload(input: {
  agent: string;
  tenant: string;
  version: string;
  env: string;
  manifestHash: string;
  expiresAt: string;
  region?: string;
}): string {
  const payload: Record<string, unknown> = {
    agent: input.agent,
    tenant: input.tenant,
    version: input.version,
    env: input.env,
    manifest_hash: input.manifestHash,
    expires_at: input.expiresAt,
  };
  if (input.region !== undefined) {
    payload.region = input.region;
  }
  return canonicalJson(payload);
}

function hmacHex(body: string, key: string): string {
  return createHmac("sha256", key).update(body, "utf8").digest("hex");
}

export function signBody(body: string, key: string, kid?: string): string {
  const prefix = kid ? `hmac-sha256:${kid}:` : "hmac-sha256:";
  return prefix + hmacHex(body, key);
}

export function verifySignature(body: string, signature: string, key: string): void {
  if (!signature.startsWith("hmac-sha256:")) {
    throw new Error("signature format is invalid");
  }
  const rest = signature.slice("hmac-sha256:".length);
  const digest = rest.includes(":") ? rest.split(":", 2)[1] : rest;
  const expected = hmacHex(body, key);
  const left = Buffer.from(expected, "hex");
  const right = Buffer.from(digest, "hex");
  if (left.length !== right.length || !timingSafeEqual(left, right)) {
    throw new Error("signature does not match the payload");
  }
}

export function issueGrant(input: {
  agent: string;
  tenant: string;
  version: string;
  env: string;
  scopes: string[];
  audience: string[];
  expiresAt: string;
  key: string;
  kid?: string;
}): Grant {
  const scopes = [...input.scopes].sort();
  const audience = [...input.audience].sort();
  const body = canonicalJson({
    agent: input.agent,
    tenant: input.tenant,
    version: input.version,
    env: input.env,
    scopes,
    audience,
    expires_at: input.expiresAt,
  });
  const signature = signBody(body, input.key, input.kid);
  return {
    token: Buffer.from(body, "utf8").toString("base64") + "." + signature,
    scopes,
    expires_at: input.expiresAt,
  };
}

export function verifyGrant(token: string, key: string, audience?: string): GrantClaims {
  const dot = token.lastIndexOf(".");
  if (dot <= 0) {
    throw new Error("grant token is malformed");
  }
  const body = Buffer.from(token.slice(0, dot), "base64").toString("utf8");
  const signature = token.slice(dot + 1);
  let claims: GrantClaims;
  try {
    claims = JSON.parse(body) as GrantClaims;
  } catch (error) {
    throw new Error(`grant token is malformed: ${String(error)}`);
  }
  verifySignature(body, signature, key);
  if (new Date(claims.expires_at).getTime() <= Date.now()) {
    throw new Error("grant has expired");
  }
  if (audience !== undefined) {
    const allowed = claims.audience ?? [];
    if (!allowed.includes("*") && !allowed.includes(audience)) {
      throw new Error(`grant is not valid for audience ${audience}`);
    }
  }
  return claims;
}

function sameSet(left: string[] = [], right: string[] = []): boolean {
  const a = [...left].sort();
  const b = [...right].sort();
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

type JsonNode =
  | { kind: "object"; entries: [string, JsonNode][] }
  | { kind: "array"; items: JsonNode[] }
  | { kind: "string"; value: string }
  | { kind: "number"; raw: string }
  | { kind: "literal"; raw: string };

/**
 * JSON metnini, sayı literallerini **koruyarak** ayrıştırır.
 *
 * Registry manifestoyu Python'da `json.dumps` ile hash'liyor: orada `2500` bir int,
 * `1.0` bir float ve metinde tam olarak böyle duruyor. `JSON.parse` her ikisini de
 * aynı JS sayısına çevirdiği için int/float ayrımı kaybolur; bu yüzden hash'i ham
 * metinden, sayıyı yeniden biçimlendirmeden hesaplamak tek kesin yol.
 * (Girdi registry'den geldiği için literal zaten Python'un `repr`'i.)
 */
function parseJsonNode(text: string): JsonNode {
  let index = 0;

  function skipWhitespace(): void {
    while (index < text.length && /\s/.test(text[index] as string)) index += 1;
  }

  function parseValue(): JsonNode {
    skipWhitespace();
    const char = text[index];
    if (char === "{") return parseObject();
    if (char === "[") return parseArray();
    if (char === '"') return { kind: "string", value: parseString() };
    const rest = text.slice(index);
    const number = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(rest);
    if (number) {
      index += number[0].length;
      return { kind: "number", raw: number[0] };
    }
    for (const literal of ["true", "false", "null"]) {
      if (rest.startsWith(literal)) {
        index += literal.length;
        return { kind: "literal", raw: literal };
      }
    }
    throw new Error(`cannot parse json at offset ${index}`);
  }

  function parseString(): string {
    const start = index;
    index += 1;
    while (index < text.length) {
      const char = text[index];
      if (char === "\\") {
        index += 2;
        continue;
      }
      if (char === '"') {
        index += 1;
        return JSON.parse(text.slice(start, index)) as string;
      }
      index += 1;
    }
    throw new Error("unterminated string in json");
  }

  function parseObject(): JsonNode {
    index += 1;
    const entries: [string, JsonNode][] = [];
    skipWhitespace();
    if (text[index] === "}") {
      index += 1;
      return { kind: "object", entries };
    }
    for (;;) {
      skipWhitespace();
      const key = parseString();
      skipWhitespace();
      if (text[index] !== ":") throw new Error(`expected ':' at offset ${index}`);
      index += 1;
      entries.push([key, parseValue()]);
      skipWhitespace();
      if (text[index] === ",") {
        index += 1;
        continue;
      }
      if (text[index] === "}") {
        index += 1;
        return { kind: "object", entries };
      }
      throw new Error(`expected ',' or '}' at offset ${index}`);
    }
  }

  function parseArray(): JsonNode {
    index += 1;
    const items: JsonNode[] = [];
    skipWhitespace();
    if (text[index] === "]") {
      index += 1;
      return { kind: "array", items };
    }
    for (;;) {
      items.push(parseValue());
      skipWhitespace();
      if (text[index] === ",") {
        index += 1;
        continue;
      }
      if (text[index] === "]") {
        index += 1;
        return { kind: "array", items };
      }
      throw new Error(`expected ',' or ']' at offset ${index}`);
    }
  }

  const node = parseValue();
  skipWhitespace();
  if (index !== text.length) throw new Error("trailing data after json value");
  return node;
}

function canonicalNode(node: JsonNode): string {
  switch (node.kind) {
    case "array":
      return `[${node.items.map((item) => canonicalNode(item)).join(",")}]`;
    case "object": {
      const entries = node.entries
        .filter(([, value]) => !(value.kind === "literal" && value.raw === "null"))
        .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
      return `{${entries
        .map(([key, value]) => `${JSON.stringify(key)}:${canonicalNode(value)}`)
        .join(",")}}`;
    }
    case "string":
      return JSON.stringify(node.value);
    default:
      return node.raw;
  }
}

/** Registry'den gelen metnin kanonik hâli (Python `json.dumps(sort_keys, ensure_ascii=False, exclude_none)`). */
export function canonicalJsonFromText(text: string): string {
  return canonicalNode(parseJsonNode(text));
}

/** Manifest hash'i ham yanıt metninden — int/float ayrımı korunur. */
export function manifestHashFromText(text: string): string {
  return `sha256:${sha256Hex(canonicalJsonFromText(text))}`;
}

/** `manifest` alanının ham metnini, üst seviye JSON'dan çıkarır. */
function manifestText(text: string): string {
  const node = parseJsonNode(text);
  if (node.kind !== "object") throw new Error("resolve response is not an object");
  for (let position = 0; position < node.entries.length; position += 1) {
    if (node.entries[position]?.[0] === "manifest" && node.entries[position]?.[1].kind === "object") {
      return canonicalNode(node.entries[position]![1]);
    }
  }
  throw new Error("resolve response has no manifest");
}

/**
 * Yanıtı **ham metinden** doğrular: manifest hash'i literallere dokunmadan,
 * Python tarafının ürettiği baytlarla aynı biçimde hesaplanır.
 * `verifyEnvelope` ile aynı kontrolleri yapar; farkı yalnız hash kaynağıdır.
 */
export function verifyEnvelopeText(
  text: string,
  key: string,
  expected: ExpectedIdentity,
): ResolvedAgent {
  const envelope = JSON.parse(text) as ResolveEnvelope;
  const expectedHash = `sha256:${sha256Hex(manifestText(text))}`;
  if (expectedHash !== envelope.manifest_hash) {
    throw new Error("manifest hash does not match the hash in the response");
  }
  // Hash kontrolü metinden yapıldı; gövde imzası yanıttaki `manifest_hash` ile doğrulanır.
  return verifyCore(envelope, key, expected);
}

/** Yanıtı nesne olarak doğrular; hash, JS sayı biçimiyle yeniden hesaplanır. */
export function verifyEnvelope(
  envelope: ResolveEnvelope,
  key: string,
  expected: ExpectedIdentity,
): ResolvedAgent {
  if (manifestHash(envelope.manifest) !== envelope.manifest_hash) {
    throw new Error("manifest hash does not match the hash in the response");
  }
  return verifyCore(envelope, key, expected);
}

function verifyCore(
  envelope: ResolveEnvelope,
  key: string,
  expected: ExpectedIdentity,
): ResolvedAgent {
  if (
    envelope.agent !== expected.agent ||
    envelope.env !== expected.env ||
    envelope.tenant !== expected.tenant ||
    (envelope.region ?? "default") !== (expected.region ?? "default")
  ) {
    throw new Error("resolve response does not match the requested identity");
  }
  const manifest = envelope.manifest as {
    agent?: string;
    tenant?: string;
    version?: string;
    tools?: string[];
    // Beceriler manifestin parçası ama grant audience'ı değil: audience araç kümesidir,
    // beceri o araçları ve kendi kapsamlarını bir araya getirir.
    skills?: string[];
    data_scopes?: string[];
    allowed_callers?: string[];
    pilot_groups?: string[];
    cloud_allowed?: boolean;
  };
  if (
    manifest.agent !== envelope.agent ||
    manifest.tenant !== envelope.tenant ||
    manifest.version !== envelope.version
  ) {
    throw new Error("manifest identity does not match the resolve response");
  }
  const body = buildSignedPayload({
    agent: envelope.agent,
    tenant: envelope.tenant,
    version: envelope.version,
    env: envelope.env,
    manifestHash: envelope.manifest_hash,
    expiresAt: envelope.expires_at,
    region: envelope.region,
  });
  verifySignature(body, envelope.signature, key);
  if (new Date(envelope.expires_at).getTime() <= Date.now()) {
    throw new Error("manifest has expired");
  }
  if (envelope.grant) {
    const claims = verifyGrant(envelope.grant.token, key);
    if (
      claims.agent !== envelope.agent ||
      claims.tenant !== envelope.tenant ||
      claims.version !== envelope.version ||
      claims.env !== envelope.env
    ) {
      throw new Error("grant does not match the resolved manifest");
    }
    if (!sameSet(claims.scopes, manifest.data_scopes ?? [])) {
      throw new Error("grant scopes do not match the manifest");
    }
    if (!sameSet(claims.audience, manifest.tools ?? [])) {
      throw new Error("grant audience does not match the manifest tools");
    }
  }
  return { ...envelope, manifest: envelope.manifest };
}

export class AgentRegistryClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly signingKey: string;
  readonly tenant: string;
  readonly region: string;

  constructor(options: {
    baseUrl: string;
    apiKey: string;
    signingKey: string;
    tenant: string;
    region?: string;
  }) {
    this.baseUrl = options.baseUrl.replace(/\/$/, "");
    this.apiKey = options.apiKey;
    this.signingKey = options.signingKey;
    this.tenant = options.tenant;
    this.region = options.region ?? "default";
  }

  async resolve(
    name: string,
    options: { env?: string; region?: string; routingKey?: string } = {},
  ): Promise<ResolvedAgent> {
    const env = options.env ?? "prod";
    const region = options.region ?? this.region;
    const query = new URLSearchParams({ env, region });
    if (options.routingKey) {
      query.set("routing_key", options.routingKey);
    }
    const url = `${this.baseUrl}/v1/agents/${encodeURIComponent(this.tenant)}/${encodeURIComponent(
      name,
    )}/resolve?${query.toString()}`;
    const response = await fetch(url, {
      headers: { Authorization: `Bearer ${this.apiKey}` },
    });
    if (!response.ok) {
      throw new Error(`registry ${response.status}: ${await response.text()}`);
    }
    // Ham metni doğrula: int/float ayrımı yalnız metinde korunur.
    const text = await response.text();
    return verifyEnvelopeText(text, this.signingKey, {
      agent: name,
      tenant: this.tenant,
      env,
      region,
    });
  }

  async attest(agent: ResolvedAgent, runId: string = randomUUID()): Promise<unknown> {
    const url = `${this.baseUrl}/v1/agents/${encodeURIComponent(this.tenant)}/${encodeURIComponent(
      agent.agent,
    )}/attest`;
    const response = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        version: agent.version,
        manifest_hash: agent.manifest_hash,
        env: agent.env,
        region: agent.region ?? "default",
        run_id: runId,
      }),
    });
    if (!response.ok) {
      throw new Error(`registry ${response.status}: ${await response.text()}`);
    }
    return response.json();
  }
}
