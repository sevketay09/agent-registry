"""Paketleme: Dockerfile ve compose uygulama servisi."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_compose_builds_the_app_next_to_the_database():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]

    assert services["app"]["build"]["context"] == "."
    assert services["app"]["build"]["additional_contexts"]["sdk"] == "../agent-registry-sdk"
    assert services["app"]["depends_on"]["db"]["condition"] == "service_healthy"
    assert any("8100:8100" in port for port in services["app"]["ports"])


def test_dockerfile_runs_the_registry_and_ships_the_schema():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert "agent-registry" in dockerfile
    assert "serve" in dockerfile
    assert "COPY sql ./sql" in dockerfile
    assert "uv sync --frozen --no-dev" in dockerfile
