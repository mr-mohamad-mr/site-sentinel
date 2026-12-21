"""Static guards for the files that ship the project: Docker, Compose, CI, licence, policy."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def _yaml(relative: str) -> dict[str, Any]:
    loaded = yaml.safe_load((ROOT / relative).read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _tracked_text_files() -> list[Path]:
    skip = {".venv", ".git", "__pycache__", ".mypy_cache", ".ruff_cache", ".hypothesis"}
    files = [
        p
        for p in ROOT.rglob("*")
        if p.is_file()
        and not skip & set(p.relative_to(ROOT).parts)
        and p.suffix in {".py", ".md", ".yml", ".yaml", ".toml", ".txt", ".svg", ".html", ""}
        and p.stat().st_size < 500_000
    ]
    return [p for p in files if p.name != ".coverage" and not p.name.endswith(".db")]


def test_compose_services_are_pinned_hardened_and_secret_free() -> None:
    compose = _yaml("compose.yaml")
    services: dict[str, dict[str, Any]] = compose["services"]
    assert {"db", "api", "worker", "demo-target", "migrate", "seed"} <= set(services)
    for name, service in services.items():
        image = service.get("image")
        if image is not None:
            assert ":" in image
            assert not image.endswith(":latest"), name
        if "build" in service:
            assert service["read_only"] is True, name
            assert service["cap_drop"] == ["ALL"], name
            assert "no-new-privileges:true" in service["security_opt"], name
    for port in services["api"]["ports"]:
        assert port.startswith("127.0.0.1:"), "demo ports must not listen on every interface"
    assert "ports" not in services["db"], "the database is reachable only inside the network"
    for name, service in services.items():
        env: dict[str, Any] = service.get("environment") or {}
        for key, value in env.items():
            if re.search(r"PASSWORD|SECRET|DATABASE_URL", key):
                assert "${" in str(value), f"{name}.{key} must come from the environment"


def test_compose_health_ordering_is_declared() -> None:
    services: dict[str, dict[str, Any]] = _yaml("compose.yaml")["services"]
    for name, service in services.items():
        for dep, rule in (service.get("depends_on") or {}).items():
            if rule["condition"] == "service_healthy":
                assert "healthcheck" in services[dep], (
                    f"{name} waits on {dep} without a healthcheck"
                )
    assert services["api"]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    assert services["migrate"]["command"][:3] == ["sentinel", "db", "upgrade"]


def test_dockerfile_is_multistage_pinned_and_non_root() -> None:
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert len(re.findall(r"^FROM ", text, re.MULTILINE)) == 2
    assert ":latest" not in text
    assert all(
        re.search(r":\d+\.\d+", line) for line in text.splitlines() if line.startswith("FROM ")
    )
    assert re.search(r"^USER 10001:10001$", text, re.MULTILINE)
    assert "HEALTHCHECK" in text
    assert not re.search(
        r"^(ADD|ENV\s+\w*(PASSWORD|SECRET)\w*)", text, re.MULTILINE | re.IGNORECASE
    )
    ignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
    assert {".env", ".git", ".venv"} <= set(ignore)


def test_ci_runs_the_full_matrix_and_every_gate() -> None:
    workflow = _yaml(".github/workflows/ci.yml")
    assert workflow["permissions"] == {"contents": "read"}
    raw: dict[Any, Any] = dict(workflow)
    triggers = raw.get(True) or raw["on"]  # PyYAML parses a bare `on` as True
    assert "pull_request_target" not in triggers
    jobs = workflow["jobs"]
    assert jobs["test"]["strategy"]["matrix"]["python"] == ["3.11", "3.12", "3.13"]
    steps = " ".join(str(step.get("run", "")) for job in jobs.values() for step in job["steps"])
    for needle in ("ruff check", "ruff format --check", "mypy", "pytest", "--cov", "pip-audit"):
        assert needle in steps, needle
    uses = [s["uses"] for job in jobs.values() for s in job["steps"] if "uses" in s]
    assert any(u.startswith("docker/build-push-action") for u in uses)
    for job in jobs.values():
        for step in job["steps"]:
            if str(step.get("uses", "")).startswith("actions/checkout"):
                assert step["with"]["persist-credentials"] is False


def test_dependabot_covers_every_ecosystem_in_the_repo() -> None:
    ecosystems = {u["package-ecosystem"] for u in _yaml(".github/dependabot.yml")["updates"]}
    assert ecosystems == {"pip", "github-actions", "docker"}


def test_licence_policy_and_public_name() -> None:
    licence = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert licence.startswith("MIT License")
    assert "Copyright (c) 2026 Mamad Mirza" in licence
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "ownership is proven" in security
    assert "Report a vulnerability" in security


def test_legal_name_never_appears_in_the_repository() -> None:
    needle = "mirza" + "ii"  # built from parts so this file does not contain the literal
    offenders = [
        str(p.relative_to(ROOT))
        for p in _tracked_text_files()
        if needle in p.read_text(encoding="utf-8", errors="ignore").lower()
    ]
    assert offenders == []


@pytest.mark.parametrize("name", ["architecture.md", "architecture.svg"])
def test_architecture_docs_exist(name: str) -> None:
    assert (ROOT / "docs" / name).stat().st_size > 500
