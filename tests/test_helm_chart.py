"""Helm chart: chart metadatası ve webhook bağlantıları."""

from __future__ import annotations

import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "ops" / "k8s" / "helm" / "agent-registry"


def test_chart_metadata_and_values_parse():
    chart = yaml.safe_load((CHART / "Chart.yaml").read_text(encoding="utf-8"))
    values = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))

    assert chart["apiVersion"] == "v2"
    assert chart["name"] == "agent-registry"
    assert values["existingSecret"]
    assert values["admission"]["failurePolicy"] == "Fail"

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = pyproject["project"]["version"]
    assert chart["appVersion"] == version
    assert values["image"]["repository"] == "ghcr.io/ilkerhalil/agent-registry"
    assert values["image"]["tag"] == version
    assert values["postgres"]["enabled"] is True


def test_templates_wire_the_admission_webhook():
    text = "\n".join(
        path.read_text(encoding="utf-8") for path in sorted((CHART / "templates").glob("*.yaml"))
    )

    assert "kind: ValidatingWebhookConfiguration" in text
    assert "agent_registry.admission:app" in text
    assert "path: /validate" in text
    assert "failurePolicy: {{ .Values.admission.failurePolicy }}" in text
    assert 'resources: ["pods"]' in text
    assert 'args: ["init-db"]' in text
    assert "path: /readyz" in text
    assert "--ssl-certfile" in text
    assert "genSignedCert" in text
    assert "caBundle: {{ $caBundle | quote }}" in text
    assert "kind: StatefulSet" in text

    if shutil.which("helm"):
        rendered = subprocess.run(
            ["helm", "template", "docket", str(CHART)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert rendered.returncode == 0, rendered.stderr
        docs = [doc for doc in yaml.safe_load_all(rendered.stdout) if doc]
        kinds = {(doc["kind"], doc["metadata"]["name"]) for doc in docs}
        assert ("Deployment", "docket-registry") in kinds
        assert ("Deployment", "docket-admission") in kinds
        assert ("Secret", "docket-admission-tls") in kinds
        assert ("StatefulSet", "docket-postgres") in kinds
        webhook = next(doc for doc in docs if doc["kind"] == "ValidatingWebhookConfiguration")
        assert webhook["webhooks"][0]["clientConfig"]["caBundle"]

        with_ingress = subprocess.run(
            ["helm", "template", "docket", str(CHART), "--set", "ingress.enabled=true"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert with_ingress.returncode == 0, with_ingress.stderr
        ingress_docs = [doc for doc in yaml.safe_load_all(with_ingress.stdout) if doc]
        assert any(
            doc["kind"] == "Ingress" and doc["metadata"]["name"] == "docket" for doc in ingress_docs
        )


def _render(*args: str) -> list[dict]:
    rendered = subprocess.run(
        ["helm", "template", "docket", str(CHART), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    assert rendered.returncode == 0, rendered.stderr
    return [doc for doc in yaml.safe_load_all(rendered.stdout) if doc]


def _one(docs: list[dict], kind: str, name: str) -> dict:
    return next(d for d in docs if d["kind"] == kind and d["metadata"]["name"] == name)


needs_helm = pytest.mark.skipif(shutil.which("helm") is None, reason="helm is not installed")


@needs_helm
def test_migrations_run_as_a_hook_job_not_an_init_container():
    bundled = _render()
    deployment = _one(bundled, "Deployment", "docket-registry")
    assert "initContainers" not in deployment["spec"]["template"]["spec"]

    job = _one(bundled, "Job", "docket-registry-migrate")
    # Paketli Postgres ilk kurulumda hook'tan önce yok: kurulumdan sonra, yükseltmeden önce.
    assert job["metadata"]["annotations"]["helm.sh/hook"] == "post-install,pre-upgrade"
    pod = job["spec"]["template"]
    assert pod["spec"]["containers"][0]["args"] == ["init-db"]
    assert pod["spec"]["restartPolicy"] == "OnFailure"
    # Job pod'u Service'in seçicisine uymamalı.
    assert pod["metadata"]["labels"]["component"] == "migrate"

    external = _render(
        "--set", "postgres.enabled=false", "--set", "registry.databaseUrlSecret=docket-db"
    )
    job = _one(external, "Job", "docket-registry-migrate")
    assert job["metadata"]["annotations"]["helm.sh/hook"] == "pre-install,pre-upgrade"


@needs_helm
def test_disruption_budget_and_callers_file_are_off_by_default():
    docs = _render()
    assert not [d for d in docs if d["kind"] == "PodDisruptionBudget"]
    spec = _one(docs, "Deployment", "docket-registry")["spec"]["template"]
    assert [v["name"] for v in spec["spec"]["volumes"]] == ["grant-key"]
    assert "annotations" not in spec["metadata"]

    docs = _render(
        "--set", "registry.podDisruptionBudget.enabled=true",
        "--set", "registry.callers.configMap=docket-callers",
        "--set", "registry.podAnnotations.rev=abc",
    )  # fmt: skip
    budget = _one(docs, "PodDisruptionBudget", "docket-registry")["spec"]
    assert budget["minAvailable"] == 1
    assert budget["selector"]["matchLabels"]["component"] == "registry"
    spec = _one(docs, "Deployment", "docket-registry")["spec"]["template"]
    assert spec["metadata"]["annotations"] == {"rev": "abc"}
    volume = next(v for v in spec["spec"]["volumes"] if v["name"] == "callers")
    assert volume["configMap"]["name"] == "docket-callers"
    assert volume["configMap"]["items"] == [{"key": "callers.yaml", "path": "callers.yaml"}]
    mount = next(m for m in spec["spec"]["containers"][0]["volumeMounts"] if m["name"] == "callers")
    assert (mount["mountPath"], mount["subPath"]) == ("/app/catalogs/callers.yaml", "callers.yaml")
