# Agent Registry — Plan

> Ajan kataloğu ve çalışma zamanı çözümleme servisi.
> Tez: **registry bir katalog değil, çalışma zamanının tek doğruluk kaynağı ve denetim defteridir.**
> Katalog görünümü bunun yan ürünüdür.

## Problem

Kurumda ajanlar dağınık üretiliyor: aynı işi yapan kopyalar, sahibi bilinmeyen sürümler,
hangi ajanın hangi veriye eriştiğinin merkezi kaydı yok. Merkezi bir liste tutmak yetmiyor —
liste, çalışma zamanını bağlamadığı sürece kâğıt üstünde kalır.

## Çözüm

Üç sözleşme:

```
manifest   ajanın ne olduğu, neye eriştiği, nasıl değerlendirildiği (immutable, imzalı)
runtime    yalnız registry'den yüklenen imzalı manifest ile çalışır
registry   değişmez sürümler + onay kayıtları + append-only denetim izi
```

**Kaçış yolu yok:** kayıtsız ajanı çalıştırmanın bir yolu bırakılmaz.

## Kapsam (v0.1 — bu depo)

| Var | Yok (bilinçli) |
|---|---|
| Postgres şeması (6 tablo, append-only audit) | Model ağırlıkları saklama |
| Manifest şeması + doğrulama | Eval **çalıştırma** (yalnız sonuç kaydı) |
| Sürüm yaşam döngüsü (draft→active→retired) | Prompt/artifact depolama |
| HMAC imzalama + doğrulama | Cosign/Sigstore backend (arayüz hazır) |
| REST API (7 uç nokta) | Web arayüzü |
| CI kapısı (7 kontrol, CLI) | Çok bölgeli dağıtım |
| Çok kiracılı ayrım (tenant) | Kiracılar arası paylaşım |
| pytest testleri | Yük testi |

## Mimari

```
Git (manifestler)  ──PR+review──►  CI kapısı (7 kontrol)
                                        │ geçerse
                                        ▼
                              Registry (Postgres, append-only)
                                        │ resolve + imza
                                        ▼
                              Runtime (yalnız imzalı manifest)
```

Git manifestlerin kaynağıdır; registry ondan üretilen indekstir. **Registry elle düzenlenmez** —
her değişiklik Git'ten gelir, aksi hâlde denetim izi anlamını yitirir.

## Veri modeli

```sql
agent           name, tenant, owner_team, purpose, criticality,
                data_classification, created_at, retired_at
agent_version   agent_id, semver, manifest_json, manifest_hash, git_commit,
                state, eval_result, signed_by, created_by           (IMMUTABLE)
deployment      version_id, agent_id, env, region, config_hash, deployed_by, status
promotion       from_version, to_version, gate_results_json, approver, decision
dependency      version_id, kind(agent|tool|dataset|model), ref, required
audit_event     actor, action, object_type, object_id, before/after_hash, ts
```

Kısıtlar:
- `UNIQUE(agent_id, semver)`
- `UNIQUE INDEX ... WHERE state='active'` → ajan başına tek aktif sürüm (prod)
- `UNIQUE INDEX ... (agent_id, env) WHERE status='active'` → ajan + ortam başına tek aktif deployment
- `audit_event` üzerinde UPDATE/DELETE trigger ile reddedilir

## Yaşam döngüsü

```
draft ──validate──► validated ──promote──► active ──deprecate──► deprecated ──retire──► retired
                        │                                            ▲
                        └──────────── blocked (güvenlik) ────────────┘
```

- `resolve` sürümü `deployment` tablosundan **ortam bazında** çözer; aktif deployment yoksa 404
- `promote --env prod` aktif sürümü değiştirir; prod dışı terfi sürümü `candidate` yapar ve
  prod'daki aktif sürümü etkilemez
- `deprecated` / `retired` / `blocked` sürümlerin tüm deployment'ları kapatılır
- `retired` geri dönmez; geri dönüş = yeni sürüm
- `blocked` yalnız güvenlik rolü tarafından konur/kaldırılır

## API

```
POST /v1/agents                                      ajan kaydı
POST /v1/agents/{tenant}/{name}/versions             yeni sürüm (immutable)
GET  /v1/agents/{tenant}/{name}/versions/{v}/eval    eval kanıtı + artefakt
POST .../versions/{v}:validate                       eval sonucunu kaydet + doğrula
POST .../versions/{v}:promote                        sunucuda kapıyı koşarak terfi
POST .../versions/{v}:rollback                       yeni sürüm açarak geri dönüş
POST .../versions/{v}:deprecate|retire|block         yaşam döngüsü
POST /v1/agents/{tenant}/{name}:retire               ajanı emekliye ayır
GET  .../resolve?env=&region=&routing_key=           imzalı çözümleme (audit'li)
POST .../attest                                      runtime yüklediği sürümü bildirir
POST /v1/grants/verify                               grant doğrulama (anahtarsız araçlar)
POST /v1/freezes                                     tek araç/model/yazma dondurma
POST /v1/freezes:request-unfreeze · :unfreeze        kapsamlı çözme (iki kişi)
GET  /v1/revocations?since=&scopes=all               dondurma olayları (kapsamlılar yalnız all ile)
GET  /v1/policy-bundle?env=&tenant=&format=          ortamda yürürlükteki tüm politikalar
GET  /v1/keys                                        grant public key'leri (JWKS)
POST /v1/promotions/{id}/approve                     dört göz onayı
GET  /v1/agents?tenant=&owner=&stale=&limit=&offset= envanter
GET  /v1/audit?object_type=&object_id=&before_id=&since=&until=
GET  /v1/export/audit?tenant=&since=&until=          JSONL uyum dışa aktarımı
PUT/GET /v1/catalogs/{tools|models|teams}?tenant=    kiracı + global kataloglar
GET  /v1/catalogs/{kind}/{name}/impact?tenant=       etki analizi
PUT/GET /v1/policies?tenant=                         policy-as-code
PUT/GET /v1/webhooks?tenant=                         webhook abonelikleri
GET  /metrics                                        Prometheus
GET  /healthz · /readyz · /ui                        probe'lar + salt-okunur kabuk
```

`/healthz`, `/readyz` ve `/ui` dışındaki tüm uçlar kimlik doğrulaması ister (API anahtarı
veya OIDC); yetki rol ve kiracı kapsamıyla denetlenir (bkz. Güvenlik kararları).

`resolve` yanıtı imza taşır:

```json
{"agent":"claim-triage","version":"2.3.1","env":"prod","manifest":{...},
 "manifest_hash":"sha256:...","signature":"hmac-sha256:...","expires_at":"...",
 "grant":{"token":"...","scopes":["claims:read"],"expires_at":"..."}}
```

## CI kapısı — 8 kontrol + policy

```
1  manifest_schema    manifest şeması geçerli
2  eval_evidence      kanıt alanları tam, imza (gerekiyorsa) geçerli
3  eval               eşikler sağlandı, regresyonda kayıp yok
4  data_scopes        data_scopes ⊆ ekibin izin listesi
5  team               sahip ekip tanımlı, on-call var
6  tools              tüm araçlar katalogda kayıtlı
7  models             model_policy modelleri katalogda kayıtlı
8  scope_conflict     çakışan kapsam yok (çalıştırılamazsa fail-closed)
+  policy             aktif tenant/global politika varsa eklenir
```

Kontroller önce registry kataloglarını okur; boşsa YAML dosyalarına (tools.yaml,
models.yaml, teams.yaml) düşer (yerel/CI).

Aynı kontroller `promote` sırasında **registry tarafından yeniden koşulur**; istemcinin
gönderdiği bir kapı sonucuna güvenilmez. Kapı geçmezse sürüm `validated` kalır, `promotion`
tablosuna `rejected` kaydı ve `audit_event`'e `version.promote_rejected` yazılır.

## Güvenlik kararları

- **API kimlik doğrulaması zorunlu.** Bearer API anahtarları `REGISTRY_API_KEYS` ortam
  değişkeninden (JSON) okunur. Roller: `runtime` (resolve), `publisher` (yazma uçları),
  `security` (block + audit). Her anahtar bir kiracı kümesine bağlıdır; `*` tüm kiracılar.
  Anahtar tanımlı değilse sunucu başlamaz. `X-Actor` / `X-Role` başlıkları kaldırıldı;
  aktör ve rol yalnız token'dan gelir. v0.2'de OIDC/mTLS backend'i aynı `Principal`
  arayüzünü üretir.
- **İmza zorunlu.** `resolve` imzasız/geçersiz manifest döndürmez.
- **İmza anahtarı ortamdan** (`REGISTRY_SIGNING_KEY`); kodda asla.
- **Anahtar rotasyonu:** imza `kid` taşır; `REGISTRY_SIGNING_KEYS` eski anahtarları
  doğrulama kümesinde tutar, `REGISTRY_SIGNING_KEY_ID` imzalayanı seçer.
- **Registry çökerse** runtime son imzalı kopyayla çalışır (TTL'li) — imzasız asla.
- **Tenant izolasyonu** servis katmanında: `resolve` yalnız kendi kiracısını çözer.
- **Audit append-only**: trigger, UPDATE ve DELETE'i reddeder.

## Kilometre taşları

| # | İçerik | Durum |
|---|---|---|
| M0 | Şema, manifest, imza, yaşam döngüsü, API, kapı CLI, testler, docker | **TAMAM** (99 test, %93 kapsam) |
| M1 | Eval sonuçlarının kalıcı referansı (içerik adresli depo) + regresyon karşılaştırması | **TAMAM** |
| M2 | Araç/model kataloglarının registry'ye taşınması + etki analizi | **TAMAM** |
| M3 | Cosign imza backend'i + runtime SDK (`resolve` istemcisi) | **TAMAM** |
| M4 | Metrikler (durum dağılımı, deployment, bayat, bloklu), Prometheus | **TAMAM** |
| M6 | Eval kanıtı (zorunlu alanlar) + imzalı eval (attestation) | **TAMAM** |
| M7 | Runtime authority: kid rotasyonu, attestation/kapsama, scope grant, OIDC, rollback, bölge/canary, policy, dört göz, webhook, salt-okunur UI | **TAMAM** (219 test, %91 kapsam) |
| M8 | Hardening: runtime kimlik bağlama, audit/immutability sıkılaştırma, webhook şifreleme, migration defteri, /readyz, Docker, rate/body limit, request-id/OTel, grant audience/verify, TS SDK, canary attest, bölge fallback, onay süresi, audit export, rapor, Hypothesis | **TAMAM** (283 test, %91 kapsam) |
| M9 | Teknik borç & doğrulama: api/store paketleri, mypy + tsc, Docker build, gerçek webhook alıcısı, JWKS e2e, k6 CI job'u, OTel extra doğrulaması | **TAMAM** (287 test, %92 kapsam) |
| M10 | Enforcement foundation: Ed25519 grant, JWKS, keys CLI, admission webhook, Helm chart | **TAMAM** (308 test, %91 kapsam) |
| M5 | Test katmanları: CLI, gerçek HTTP, eşzamanlılık, CI'da cosign + kapsam eşiği | **TAMAM** |
| M11 | Veri düzlemi kardeş depolara ayrıldı: `agent-runner` (imzalı manifest + canlı grant altında çalıştırma, MCP şema onayı, bütçe ölçümü, run attestation) ve `evalkit` (içerik adresli dataset, imzalı eval kanıtı, regresyon kapısı). `runtime` SDK ham grant token'ını dışarı verir, `py.typed` yayınlanır | **TAMAM** |

## Kardeş depolar

Registry kontrol düzlemidir: neyin çalışabileceğini söyler. Çalıştığını ve kanıtlandığını
gösteren iki depo ayrı yaşar, çünkü ikisi de bu servis olmadan da anlamlıdır:

- **[agent-runner](https://github.com/ilkerhalil/agent-runner)** — `resolve` edilen imzalı manifesti
  çalıştırır; araçları manifest allowlist'i + grant kapsamı + MCP kilidi üzerinden geçirir, model
  bütçesini çağrı çağrı ölçer, her adımı span olarak yayımlar ve koşuyu attest eder.
- **[evalkit](https://github.com/ilkerhalil/evalkit)** — registry'nin istediği kanıtı üretir:
  içerik adresli dataset, sürümü kilitli harness, imzalı sonuç, baseline'a karşı regresyon kapısı.
  Sonucu registry'nin kendi doğrulayıcısıyla doğrular; ayrı bir şema uydurmaz.

## Riskler

| Risk | Etki | Önlem |
|---|---|---|
| Registry "ikinci CMS"e dönüşür | Denetim izi anlamsızlaşır | Elle yazma yolu yok; yalnız Git'ten |
| Kayıtsız çalıştırma yolu bırakılır | Katalog boş kalır | Runtime sözleşmesi + CI kapısı |
| Manifest şişer, bürokrasi olur | Ekipler kaçınır | Zorunlu alanlar minimum; gerisi opsiyonel |
| Registry tek arıza noktası olur | Üretim durur | İmzalı son kopya + TTL önbellek |

## Teknoloji

```
Python 3.12+ · FastAPI · psycopg3 · Pydantic v2 · pytest · ruff
Postgres 16 (docker, port 5433) · uv (bağımlılık yönetimi)
```

Mevcut MLflow benzeri bir model registry'ye **zorlanmadı**: model odaklı; ajan sürümü,
araç kapsamı, izin kümesi ve emeklilik semantiği taşımıyor.
