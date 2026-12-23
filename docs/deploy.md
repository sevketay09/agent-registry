# Deploying docket

Every path on this page has been executed against the release it describes: Docker Compose from a
fresh volume, the published wheels in a clean virtualenv, the GHCR image, and the Helm chart on a
real `kind` cluster (v1.30) including the admission webhook and an idempotent `helm upgrade`.

## What you are deploying

```
clients / UI ──► docket serve :8100 ──► Postgres 16
                      │
                      └──► artifact directory (eval evidence files)
Kubernetes API ──► admission webhook :8443 (internal HTTPS) ──► docket serve
```

| Port | Route | Auth | Purpose |
|---|---|---|---|
| 8100 | `GET /healthz` | none | liveness — process is up |
| 8100 | `GET /readyz` | none | readiness — database reachable (503 otherwise) |
| 8100 | `GET /ui` | none (static shell) | browser UI; calls carry the user's key |
| 8100 | `GET /docs`, `GET /openapi.json` | none | OpenAPI UI and contract |
| 8100 | `/v1/*` | `Authorization: Bearer <api key>` | agents, versions, evals, promotions, resolve, policies, catalogues, audit, transparency |
| 8443 | `POST /validate` | Kubernetes API server | ValidatingAdmissionWebhook; HTTPS only |

Expose **only** the registry service (8100) behind TLS. `/healthz`, `/readyz` and `/ui` are
unauthenticated on purpose; every `/v1/*` call needs a key. The admission service (8443) is
cluster-internal and must never be routed by an Ingress.

Environment that every path needs:

| Variable | Required | Meaning |
|---|---|---|
| `DATABASE_URL` | yes | Postgres 16 DSN, e.g. `postgresql://registry:***@host:5432/agentregistry?sslmode=disable` |
| `REGISTRY_SIGNING_KEY` | yes | HMAC key for resolve signatures and audit roots (`openssl rand -hex 32`) |
| `REGISTRY_API_KEYS` | yes | JSON map `key -> {actor, roles, tenants}`; roles: `publisher`, `security`, `runtime`, `compliance` |
| `REGISTRY_WEBHOOK_KEY` | only for webhook writes | required before any webhook subscription can be created |
| `GRANT_SIGNING_KEY_PATH` | optional | Ed25519 key file for signed grants (`docket keys generate --kid k1 --dir ./keys`) |
| `AGENT_MANIFEST_KEY` | optional | Ed25519 key file for signed Agent Manifest exports |

API keys are the actor identity — the client never sends its name. Example covering the three
roles used in the examples:

```json
{
  "pub-1": {"actor": "ci", "roles": ["publisher"], "tenants": ["denizbank"]},
  "rt-1":  {"actor": "runtime", "roles": ["runtime"], "tenants": ["denizbank"]},
  "sec-1": {"actor": "sec", "roles": ["security"], "tenants": ["*"]}
}
```

## Path 1 — Docker Compose (fastest local stack)

```bash
git clone https://github.com/ilkerhalil/agent-registry.git
cd agent-registry
cp .env.example .env
sed -i "s|^REGISTRY_SIGNING_KEY=.*|REGISTRY_SIGNING_KEY=$(openssl rand -hex 32)|" .env
docker compose up -d --build
curl -s http://127.0.0.1:8100/healthz          # {"status":"ok"}
```

- UI: <http://127.0.0.1:8100/ui> — the `.env.example` keys are `denizbank`-scoped dev keys.
- Postgres is on `127.0.0.1:5433` (`registry` / `registry` / `agentregistry`).
- The container runs `docket init-db && docket serve`; a fresh volume applies all 27 migrations and
  serves 7 tools, 3 skills, 4 models, 3 MCP servers.
- `docker compose down` stops it; add `-v` to delete the database volume.
- macOS: `sed -i '' "s|…|…|" .env`, and use `base64 < ca.crt | tr -d '\n'` where this page uses
  `base64 -w0` (`openssl rand -hex 32` and Docker behave the same).

## Path 2 — Published wheels, your own Postgres

Run from an empty directory (a checkout with a `.env` would override these variables):

```bash
docker compose up -d db        # or any Postgres 16; see DATABASE_URL
python -m venv .venv && . .venv/bin/activate
pip install "docket-server==0.10.2" "docket-sdk==0.2.0"

export DATABASE_URL="postgresql://registry:registry@127.0.0.1:5433/agentregistry"
export REGISTRY_SIGNING_KEY="$(openssl rand -hex 32)"
export REGISTRY_API_KEYS='{"pub-1":{"actor":"ci","roles":["publisher"],"tenants":["denizbank"]},"rt-1":{"actor":"runtime","roles":["runtime"],"tenants":["denizbank"]},"sec-1":{"actor":"sec","roles":["security"],"tenants":["*"]}}'

docket init-db                 # schema applied (27 migrations)
docket doctor                  # RESULT: OK
docket serve --host 127.0.0.1 --port 8100
```

The four published packages and their compatible latest versions: `docket-server 0.10.2`,
`docket-sdk 0.2.0`, `docket-runner 0.1.4`, `docket-evalkit 0.1.2`.

## Path 3 — Prebuilt image, your own Postgres

```bash
docker network create docket
docker run -d --name docket-db --network docket \
  -e POSTGRES_USER=registry -e POSTGRES_PASSWORD=registry -e POSTGRES_DB=agentregistry \
  postgres:16-alpine

docker run -d --name docket-registry --network docket -p 127.0.0.1:8100:8100 \
  -e DATABASE_URL='postgresql://registry:registry@docket-db:5432/agentregistry?sslmode=disable' \
  -e REGISTRY_SIGNING_KEY="$(openssl rand -hex 32)" \
  -e REGISTRY_API_KEYS='{"sec-1":{"actor":"sec","roles":["security","publisher"],"tenants":["*"]}}' \
  ghcr.io/ilkerhalil/agent-registry:0.10.2 \
  sh -c 'docket init-db && docket serve --host 0.0.0.0 --port 8100'

curl -s http://127.0.0.1:8100/readyz            # {"status":"ok"}
```

Image: `ghcr.io/ilkerhalil/agent-registry:0.10.2` (also `:latest`), public, no registry login.
Eval evidence files default to `/app/artifacts` inside the container; mount a volume there if you
keep them. Postgres is the source of truth — see [Operations](operations.md) for backups.

## Path 4 — Source checkout (development)

The dev extras install `docket-sdk` editable from the sibling directory, so clone both:

```bash
git clone https://github.com/ilkerhalil/agent-registry.git
git clone https://github.com/ilkerhalil/agent-registry-sdk.git   # must sit next to the registry
cd agent-registry
cp .env.example .env
sed -i "s|^REGISTRY_SIGNING_KEY=.*|REGISTRY_SIGNING_KEY=$(openssl rand -hex 32)|" .env
docker compose up -d db
uv sync --extra dev
uv run docket init-db
uv run docket doctor
uv run docket serve --port 8100
```

End-to-end checks with a fresh database:

```bash
createdb -h 127.0.0.1 -p 5433 -U registry docket_demo
DATABASE_URL="postgresql://registry:registry@127.0.0.1:5433/docket_demo" uv run python examples/demo.py
# Done: register → version → eval → promote → signed resolve → audit.

createdb -h 127.0.0.1 -p 5433 -U registry docket_gate
DATABASE_URL="postgresql://registry:registry@127.0.0.1:5433/docket_gate" uv run docket init-db
DATABASE_URL="postgresql://registry:registry@127.0.0.1:5433/docket_gate" bash examples/gate_all.sh
# pass=3 fail=7
```

`gate_all.sh` reads active scope conflicts from the database in `.env`; point it at a fresh
database (initialised with `init-db`) to get the advertised 3/7, otherwise old agents on the same
team produce `scope_conflict` failures.

## Path 5 — Kubernetes (Helm chart)

The chart lives at `ops/k8s/helm/agent-registry` (`helm lint` clean, chart `appVersion` is checked
against `pyproject.toml` by the test suite). It deploys:

- **registry** — Deployment + Service (`<release>-registry:8100`); probes use `/healthz`
  (startup/liveness) and `/readyz` (readiness, database reachability).
- **migration** — Job `<release>-registry-migrate` runs `docket init-db` as a Helm hook: before every
  upgrade, and on first install before the release (`pre-install`) with an external database, or
  right after it (`post-install`) with the bundled Postgres. In the second case API calls can fail
  for the seconds until the Job finishes.
- **admission** — Deployment + Service (`<release>-admission:8443`, HTTPS); runs
  `uvicorn agent_registry.admission:app` with a serving certificate.
- **TLS** — by default the chart generates a CA and serving certificate into
  `<release>-admission-tls`, wires `caBundle` into the webhook and **reuses the existing secret on
  upgrades** (a repeated `helm install/upgrade` keeps the same CA and does not roll the pod). If
  the secret is lost, the next upgrade regenerates it and rolls the admission pod.
- **ValidatingWebhookConfiguration** — pods `CREATE`/`UPDATE`, `failurePolicy` default `Fail`,
  scoped by `namespaceSelector` to namespaces labelled `agent-registry.io/enforce: "true"`.
- **Ingress** — optional (`ingress.enabled: false` by default), registry Service only.
- **Postgres** — optional single-node StatefulSet + headless Service + Secret + PVC
  (`postgres.enabled: true` by default, for local/demo clusters).

Prerequisites: `kubectl`, `helm` 3, a cluster. The chart does **not** create the keys Secret or an
Ingress.

### 5.1 Keys Secret (required)

Generate an Ed25519 grant key pair once (local CLI or the image):

```bash
mkdir -p keys
docker run --rm -v "$PWD/keys:/keys" ghcr.io/ilkerhalil/agent-registry:0.10.2 \
  docket keys generate --kid k1 --dir /keys
```

Create the namespace and the secret under the name `existingSecret` expects (`agent-registry`):

```bash
kubectl create namespace docket
kubectl -n docket create secret generic agent-registry \
  --from-literal=signing-key="$(openssl rand -hex 32)" \
  --from-literal=api-keys='{"pub-1":{"actor":"ci","roles":["publisher"],"tenants":["denizbank"]},"rt-1":{"actor":"runtime","roles":["runtime"],"tenants":["denizbank"]},"sec-1":{"actor":"sec","roles":["security"],"tenants":["*"]}}' \
  --from-literal=admission-api-key='rt-1' \
  --from-file=grant.key=keys/k1.key --from-file=grant.pub=keys/k1.pub
```

- `admission-api-key` must name one of the `api-keys` entries with the `runtime` role and access to
  every tenant whose pods will be admitted. Use a `tenants: ["*"]` runtime key when the webhook
  guards several tenants.
- `grant.key` signs grants; `grant.pub` lets the webhook verify them. Keep both out of git.

### 5.2 Local Kubernetes with kind (all-in-one)

```bash
# exact image the chart defaults to; skipping the in-cluster pull:
docker pull ghcr.io/ilkerhalil/agent-registry:0.10.2
kind create cluster --name docket
kind load docker-image ghcr.io/ilkerhalil/agent-registry:0.10.2 --name docket

# namespace + keys secret from 5.1, then:
helm install docket ops/k8s/helm/agent-registry -n docket
kubectl -n docket rollout status deploy/docket-registry --timeout=180s
kubectl -n docket rollout status deploy/docket-admission --timeout=180s
kubectl -n docket get pods

kubectl -n docket logs job/docket-registry-migrate   # schema applied
kubectl -n docket exec deploy/docket-registry -- docket doctor   # RESULT: OK

kubectl -n docket port-forward svc/docket-registry 8100:8100
# open http://127.0.0.1:8100/ui
```

Verified on kind v1.30: pods `docket-registry-*`, `docket-admission-*`, `docket-postgres-0` ready,
27 migrations applied, `/healthz` and `/readyz` 200, `/ui` 200.

If the cluster has no default StorageClass, either set
`--set postgres.persistence.storageClass=<sc>` or run the bundled database without persistence:
`--set postgres.persistence.enabled=false` (data is lost with the pod).

### 5.3 Production Kubernetes with an external database

```bash
kubectl -n docket create secret generic docket-db \
  --from-literal=database-url='postgresql://docket:<password>@db.internal:5432/docket?sslmode=require'

helm upgrade --install docket ops/k8s/helm/agent-registry -n docket \
  --set postgres.enabled=false \
  --set registry.databaseUrlSecret=docket-db
```

- `registry.databaseUrlSecret` reads key `database-url` by default; override with
  `registry.databaseUrlSecretKey`. (`registry.databaseUrl` accepts a plain URL for throwaway tests;
  `postgres.enabled=true` builds the URL to the bundled service.)
- Extra environment variables go through `registry.extraEnv` (list of `{name, value}` or
  `{name, valueFrom}`), for example `REGISTRY_WEBHOOK_KEY` or `SIGNING_BACKEND=cosign` with a
  mounted key file.
- **Bring your own webhook certificate** instead of the generated one:

  ```bash
  kubectl -n docket create secret tls docket-admission-custom --cert=tls.crt --key=tls.key
  helm upgrade docket ops/k8s/helm/agent-registry -n docket \
    --set admission.tls.existingSecret=docket-admission-custom \
    --set admission.tls.caBundle="$(base64 -w0 < ca.crt)"
  ```

  The service DNS name is `<release>-admission`, `<release>-admission.<namespace>`,
  `<release>-admission.<namespace>.svc` and `...svc.cluster.local` — the certificate must cover
  those names. Changing the bundle or the secret content changes the pod's `tls-rev` annotation,
  so the admission pod rolls and reloads the certificate.

### 5.4 Exposing the registry

The chart can render the Ingress for you; it always points at `<release>-registry:<port>` and never
at `<release>-admission`:

```bash
helm upgrade docket ops/k8s/helm/agent-registry -n docket \
  --set ingress.enabled=true \
  --set ingress.className=nginx \
  --set ingress.hosts[0].host=docket.example.internal \
  --set ingress.hosts[0].paths[0].path=/ \
  --set ingress.hosts[0].paths[0].pathType=Prefix
```

Or keep the Ingress in your own values/GitOps file (`ingress.hosts`, `ingress.tls`,
`ingress.annotations`, `ingress.className`). Keep `/ui` and `/v1/*` behind your TLS terminator and
access controls; every `/v1/*` request still needs a Bearer key, and `/healthz`/`/readyz` stay
unauthenticated by design.

### 5.5 Using the admission webhook

Label a namespace to opt in (pods in unlabelled namespaces are never intercepted):

```bash
kubectl label namespace apps agent-registry.io/enforce=true
```

A pod in that namespace without the five annotations is rejected by the API server:

```bash
kubectl run bad --image=busybox:1.36 -n apps
# Error from server: admission webhook "agents.agent-registry.io" denied the request:
# missing annotations: registry.io/agent, registry.io/env, registry.io/manifest-hash,
# registry.io/tenant, registry.io/version
```

An admitted pod has to match the **active** version resolved by the registry:

```bash
curl -s -H "Authorization: Bearer rt-1" \
  http://127.0.0.1:8100/v1/agents/denizbank/claim-triage/resolve?env=prod
```

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: agent-good
  namespace: apps
  annotations:
    registry.io/agent: claim-triage
    registry.io/tenant: denizbank
    registry.io/env: prod
    registry.io/version: "2.3.578"                  # version from resolve
    registry.io/manifest-hash: "sha256:7f57…"        # manifest_hash from resolve
spec:
  containers:
    - name: app
      image: busybox:1.36
      command: ["sleep", "300"]
```

Verified on kind: missing annotations → denied; wrong `manifest-hash` → `registry mismatch:
manifest-hash` denied; matching annotations → pod created; a pod in an unlabelled namespace →
created. A resolve failure or an unreachable registry also denies (fail-closed).

Operational notes:

- `admission.failurePolicy` defaults to `Fail`: if the admission pod is unavailable, pod
  `CREATE`/`UPDATE` in enforced namespaces fails. For production run
  `admission.replicas: 2` (or more) and monitor the pods; switching to `Ignore` is a deliberate
  availability-over-enforcement trade that lets unverified pods through.
- The webhook cache is per admission process; a registry promotion is visible to the next
  resolve call, so pods created after promotion are checked against the new version.
- The webhook is opt-in per namespace; remove the label to stop intercepting.

### 5.6 Values reference

| Value | Default | Notes |
|---|---|---|
| `image.repository` | `ghcr.io/ilkerhalil/agent-registry` | published image |
| `image.tag` | `0.10.2` | matches `appVersion` and `pyproject.toml` |
| `existingSecret` | `agent-registry` | keys: `signing-key`, `api-keys`, `admission-api-key`, `grant.key`, `grant.pub` |
| `registry.replicas` | `1` | `docket serve` is stateless; scale out behind the Service |
| `registry.port` | `8100` | |
| `registry.databaseUrl` | `""` | plain URL, throwaway use only |
| `registry.databaseUrlSecret` | `""` | Secret name with the DSN (`database-url` key by default) |
| `registry.databaseUrlSecretKey` | `database-url` | |
| `registry.extraEnv` | `[]` | appended to the migration Job and the server |
| `registry.podAnnotations` | `{}` | e.g. a checksum that rolls the pods |
| `registry.podDisruptionBudget.{enabled,minAvailable}` | `false` / `1` | use with `replicas` ≥ 2 |
| `registry.callers.{configMap,key}` | `""` / `callers.yaml` | existing ConfigMap mounted as `catalogs/callers.yaml`; restart pods after a change |
| `migration.{backoffLimit,activeDeadlineSeconds}` | `10` / `600` | migration Job |
| `admission.replicas` | `1` | use ≥2 for `failurePolicy: Fail` production |
| `admission.port` | `8443` | TLS-only |
| `admission.failurePolicy` | `Fail` | |
| `admission.namespaceSelector` | `matchLabels: agent-registry.io/enforce: "true"` | |
| `admission.tls.existingSecret` | `""` | empty → chart-generated `<release>-admission-tls` |
| `admission.tls.caBundle` | `""` | base64 PEM of `ca.crt`; required with `existingSecret` |
| `ingress.enabled` | `false` | optional Ingress for the registry Service only |
| `ingress.className` | `""` | |
| `ingress.hosts` | `[{host: docket.example.internal, paths: [{path: /, pathType: Prefix}]}]` | |
| `ingress.tls` / `ingress.annotations` | `[]` / `{}` | |
| `postgres.enabled` | `true` | single-node demo database; disable in production |
| `postgres.image` | `postgres:16-alpine` | |
| `postgres.auth.{username,password,database}` | `registry` / `registry-demo` / `agentregistry` | demo defaults — change or disable |
| `postgres.persistence.{enabled,size,storageClass}` | `true` / `1Gi` / `""` | PVC claim template |

### 5.7 Upgrades, rotation, uninstall

```bash
helm upgrade docket ops/k8s/helm/agent-registry -n docket
kubectl -n docket rollout status deploy/docket-registry --timeout=180s
kubectl -n docket exec deploy/docket-registry -- docket doctor
```

- Migrations: the `docket-registry-migrate` hook Job runs `docket init-db` before the new pods
  roll; if it fails, `helm upgrade` fails and the old pods stay. Migration files
  are append-only and checksummed; an edited migration is refused. Take a dump before upgrades
  ([Operations](operations.md)).
- Secret rotation: update `agent-registry`, then
  `kubectl -n docket rollout restart deploy/docket-registry deploy/docket-admission`. A
  `signing-key` change also invalidates old resolve signatures.
- Admission certificate: auto-generated secret is reused on upgrades; delete
  `<release>-admission-tls` and run `helm upgrade` to regenerate (webhook bundle is updated and the
  pod rolls). With `existingSecret`, update the secret and pass the new `caBundle` in the upgrade.
- Uninstall: `helm uninstall docket -n docket` leaves the Postgres PVC behind; delete it explicitly
  if the data should go. For kind: `kind delete cluster --name docket`.

### 5.8 Troubleshooting

| Symptom | Check |
|---|---|
| registry pod stuck in `Init` and logs show `failed to resolve host …-postgres` | Postgres service not ready yet; the initContainer retries until it is |
| registry `/readyz` returns 503 | database reachability: `kubectl logs deploy/<release>-registry`, DSN secret key |
| admission pod starts then restarts | `kubectl logs deploy/<release>-admission`; TLS secret keys `tls.crt`/`tls.key` |
| `kubectl exec … docket doctor` reports a failed check | follow the `[✗]` line; it names the missing migration, key or expired pending promotion |
| pods in an enforced namespace fail with `admission webhook … context deadline exceeded` | admission pod is down or cannot resolve the registry Service; fix it or scale admission up. Do not leave `failurePolicy: Fail` with a single unmonitored replica |
| pods denied with `registry mismatch: version` | the pod annotation is stale; resolve again and update annotations |
| PVC stays `Pending` | cluster has no default StorageClass; set `postgres.persistence.storageClass` or disable persistence |

## Verified in this repository

- Compose from a fresh volume: 27 migrations, `/healthz`, catalogs 7/3/4/3, UI, demo and gate
  (3/7) — `docker compose up -d --build` on a clean project and volume.
- Clean virtualenv, pinned install: `docket-server 0.10.2`, `docket-sdk 0.2.0`,
  `docket-runner 0.1.4`, `docket-evalkit 0.1.2`; `init-db`, `doctor`, `import-mcp`, `serve`.
- GHCR image with a standalone Postgres container: `init-db` + `serve`, `/healthz`, `/readyz`,
  `/ui`.
- Helm chart on kind v1.30 with bundled Postgres: install, migration, probes, UI, webhook deny
  (missing annotations and wrong hash), webhook allow (matching annotations), unlabelled namespace
  bypass, `helm upgrade` reusing the TLS secret without rolling the admission pod.
