import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest
import uvicorn
from fastapi.testclient import TestClient

from tests.dbtest import test_database_url

# Repo kökünde duran bir .env (docker compose için) testleri etkilememeli:
# "anahtar tanımlı değil → fail-closed" testleri ondan API anahtarı alıyordu.
os.environ["REGISTRY_ENV_FILE"] = ""
os.environ["DATABASE_URL"] = test_database_url()
print(
    f"[tests] database: {os.environ['DATABASE_URL'].rsplit('/', 1)[-1]}",
    file=sys.stderr,
)

from agent_registry.api import app  # noqa: E402
from agent_registry.config import get_settings  # noqa: E402
from agent_registry.db import close_pool, init_schema, pool  # noqa: E402

API_KEYS = {
    "pub-denizbank": {"actor": "ci-bot", "roles": ["publisher"], "tenants": ["denizbank"]},
    "runtime-denizbank": {
        "actor": "runtime-denizbank",
        "roles": ["runtime"],
        "tenants": ["denizbank"],
    },
    "sec-global": {"actor": "security-bot", "roles": ["security"], "tenants": ["*"]},
}

# `tests/e2e/` iki depoyu birden ister (registry + docket_runner): varsayılan koşuda
# toplanmaz, ayrı bir CI işi DOCKET_RUNNER_E2E=1 ile çalıştırır. Sayı böylece
# "473 test" olarak durur; dikişin kanıtı kendi işinde durur.
collect_ignore_glob = [] if os.environ.get("DOCKET_RUNNER_E2E") else ["e2e/*"]

PUBLISHER = {"Authorization": "Bearer pub-denizbank"}
RUNTIME = {"Authorization": "Bearer runtime-denizbank"}
SECURITY = {"Authorization": "Bearer sec-global"}

MANIFEST = {
    "agent": "claim-triage",
    "version": "2.3.1",
    "owner": "hasar-operasyon",
    "tenant": "denizbank",
    "purpose": "Hasar ihbarını branşa ve uzmanlığa yönlendirir",
    "model_policy": {
        "primary": "small-classifier",
        "escalate_to": "large-reasoner",
        "budget_usd_per_task": 0.004,
        "max_latency_p95_ms": 2500,
    },
    "tools": ["policy_lookup", "claim_read", "branch_assign"],
    "data_scopes": ["claims:read", "branches:read", "branches:write"],
    "evals": {
        "suite": "claim-triage-v4",
        "min_success_rate": 0.92,
        "must_pass": ["regression-core"],
    },
    "human_gate": "tutar > 50.000 TL ise onay",
    "cloud_allowed": True,
    "sla": {"availability": 99.5, "fallback": "insan kuyruğu"},
}

EVAL = {
    "suite": "claim-triage-v4",
    "success_rate": 0.947,
    "total_cases": 300,
    "dataset_hash": "sha256:7b1e4c9a2f8d35e60c1b7a94d2f8e31c5a6b0d7e9c4f2a8b3d6e1f0c9a7b5d2e",
    "harness_version": "docket-evalkit-0.1.1",
    "started_at": "2026-11-14T09:12:03Z",
    "finished_at": "2026-11-14T09:41:27Z",
    "suites": {
        "regression-core": {"passed": True, "success_rate": 0.95, "total_cases": 150},
        "adversarial": {"passed": True, "success_rate": 0.944, "total_cases": 150},
    },
}


@pytest.fixture(scope="session", autouse=True)
def _auth_env(tmp_path_factory):
    from cryptography.fernet import Fernet

    previous_signing_key = os.environ.get("REGISTRY_SIGNING_KEY")
    previous_webhook_key = os.environ.get("REGISTRY_WEBHOOK_KEY")
    # Kodsal varsayılan anahtar yok; testler anahtarı açıkça verir (CI gibi).
    os.environ.setdefault("REGISTRY_SIGNING_KEY", "test-signing-key")
    os.environ.setdefault("REGISTRY_WEBHOOK_KEY", Fernet.generate_key().decode("ascii"))
    os.environ["REGISTRY_API_KEYS"] = json.dumps(API_KEYS)
    os.environ["ARTIFACT_DIR"] = str(tmp_path_factory.mktemp("artifacts"))
    get_settings.cache_clear()
    yield
    os.environ.pop("REGISTRY_API_KEYS", None)
    os.environ.pop("ARTIFACT_DIR", None)
    if previous_signing_key is None:
        os.environ.pop("REGISTRY_SIGNING_KEY", None)
    else:
        os.environ["REGISTRY_SIGNING_KEY"] = previous_signing_key
    if previous_webhook_key is None:
        os.environ.pop("REGISTRY_WEBHOOK_KEY", None)
    else:
        os.environ["REGISTRY_WEBHOOK_KEY"] = previous_webhook_key
    get_settings.cache_clear()


@pytest.fixture(scope="session", autouse=True)
def _schema(_auth_env):
    init_schema()
    yield
    close_pool()


@pytest.fixture(autouse=True)
def _clean():
    with pool().connection() as conn:
        # audit_event TRUNCATE koruması yalnız bakım modunda açılır.
        conn.execute("SET LOCAL registry.maintenance = 'on'")
        conn.execute(
            "TRUNCATE revocation_event, decision, webhook_delivery, webhook, transparency_node, "
            "runtime_attestation, audit_event, promotion_approval, unfreeze_request, "
            "dependency, promotion, "
            "deployment, agent_version, agent, tool_observation, mcp_server, "
            "skill_catalog, tool_catalog, model_catalog, team_catalog, policy, "
            "scoped_unfreeze_request "
            "RESTART IDENTITY CASCADE"
        )
        conn.commit()
    yield


@pytest.fixture
def client():
    return TestClient(app, headers=PUBLISHER)


@pytest.fixture
def anon_client():
    return TestClient(app)


@pytest.fixture
def invalid_client():
    return TestClient(app, headers={"Authorization": "Bearer gecersiz-anahtar"})


@pytest.fixture
def runtime_client():
    return TestClient(app, headers=RUNTIME)


@pytest.fixture
def security_client():
    return TestClient(app, headers=SECURITY)


# Gerçek soket: iki ayrı test dosyası (in-process API testleri ve iki depo arası
# dikiş testi) aynı sunucuya ihtiyaç duyuyor, o yüzden burada duruyor.
def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="module")
def live_server():
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base = f"http://127.0.0.1:{port}"
    for _ in range(200):
        try:
            with urllib.request.urlopen(f"{base}/healthz", timeout=0.5) as resp:
                if resp.status == 200:
                    break
        except (urllib.error.URLError, TimeoutError):
            time.sleep(0.05)
    else:
        server.should_exit = True
        raise RuntimeError("uvicorn başlamadı")

    yield base
    server.should_exit = True
    thread.join(timeout=5)
