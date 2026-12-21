"""End-to-end runs against the deliberately weak demo app on a real local socket.

Nothing external is contacted: the target is ``site_sentinel.demo.target`` bound to 127.0.0.1.
"""

from __future__ import annotations

import io
import json
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from site_sentinel.checks import default_registry
from site_sentinel.cli import EXIT_FINDINGS, EXIT_OK, EXIT_UNVERIFIED, EXIT_USAGE, CliDeps, main
from site_sentinel.config import Settings
from site_sentinel.db import Finding, Scan
from site_sentinel.demo.seed import DEMO_PROJECT_NAME, seed_demo
from site_sentinel.demo.target import DEMO_TOKEN, DemoHandler, make_server, serve_in_thread
from site_sentinel.domain import ScanStatus
from site_sentinel.engine.dns import StaticDnsResolver
from site_sentinel.engine.execute import run_scan
from site_sentinel.engine.http import PoliteClient
from site_sentinel.reporting import ScanReport
from site_sentinel.scanning import ScanService, scan_diff
from site_sentinel.verification import OwnershipVerifier
from tests.conftest import FakeTlsProbe

pytestmark = pytest.mark.integration
Sessions = async_sessionmaker[AsyncSession]

EXPECTED_CHECKS = {
    "cookies.attributes",
    "cors.policy",
    "configuration.http_methods",
    "configuration.security_txt",
    "content.js_libraries",
    "content.open_redirect",
    "content.sri",
    "disclosure.banners",
    "disclosure.directory_listing",
    "disclosure.exposed_files",
    "disclosure.source_maps",
    "disclosure.stack_traces",
    "headers.csp",
    "headers.framing",
    "headers.referrer_policy",
    "tls.https",
}


@pytest.fixture
def demo_url() -> Iterator[str]:
    server = make_server()
    serve_in_thread(server)
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.fixture
def local_settings(settings: Settings) -> Settings:
    return settings.model_copy(update={"allow_private_targets": True})


async def test_scan_reports_every_planted_weakness(demo_url: str, local_settings: Settings) -> None:
    async with PoliteClient(local_settings) as client:
        outcome = await run_scan(
            demo_url,
            local_settings,
            client=client,
            tls_probe=FakeTlsProbe(),
            dns=StaticDnsResolver(),
            registry=default_registry,
        )
    report = ScanReport.from_outcome(outcome)
    found = {f.check_id for f in report.findings}
    assert found >= EXPECTED_CHECKS, sorted(EXPECTED_CHECKS - found)
    assert report.grade == "F"
    titles = " ".join(f.title for f in report.findings)
    assert "/.env" in titles
    assert "/.git/HEAD" in titles
    assert "jquery 1.12.4" in titles
    assert outcome.errors == {}
    # The env file's values are placeholders, and evidence keeps key names only.
    env = next(f for f in report.findings if f.title.endswith("/.env"))
    assert "placeholder" not in json.dumps(env.evidence)


def _cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    deps = CliDeps(
        tls_probe_factory=lambda _s: FakeTlsProbe(),
        dns_factory=lambda _s: StaticDnsResolver(),
        environ={},
    )
    return main(argv, deps=deps, stdout=out, stderr=err), out.getvalue(), err.getvalue()


def test_cli_gates_ci_on_severity_and_writes_sarif(
    demo_url: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SENTINEL_REQUESTS_PER_SECOND", "1000")
    monkeypatch.setenv("SENTINEL_BURST", "100")
    code, out, err = _cli(
        ["scan", demo_url, "--allow-private", "--format", "sarif", "--fail-on", "critical"]
    )
    assert code == EXIT_FINDINGS, err
    sarif = json.loads(out)
    assert sarif["version"] == "2.1.0"
    rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert {"disclosure.exposed_files", "cors.policy"} <= rule_ids

    code, _, _ = _cli(
        ["scan", demo_url, "--allow-private", "--format", "json", "--fail-on", "none"]
    )
    assert code == EXIT_OK

    # Without --allow-private the loopback target is refused before any request is sent.
    code, _, err = _cli(["scan", demo_url, "--fail-on", "none"])
    assert code == EXIT_UNVERIFIED, err


async def test_seed_verify_scan_and_rescan_flow(
    demo_url: str, session_factory: Sessions, local_settings: Settings
) -> None:
    async def seed() -> tuple[bool, bool]:
        async with PoliteClient(local_settings) as client:
            result = await seed_demo(
                session_factory,
                local_settings,
                email="Demo@Example.com",
                password="correct horse battery",
                target_url=demo_url,
                token=DEMO_TOKEN,
                verifier=OwnershipVerifier(local_settings, client),
            )
        return result.user_created, result.verified

    assert await seed() == (True, True)
    assert await seed() == (False, True), "seeding twice must be a no-op"

    service = ScanService(
        session_factory,
        local_settings,
        client_factory=PoliteClient,
        tls_probe_factory=lambda _s: FakeTlsProbe(),
        dns_factory=lambda _s: StaticDnsResolver(),
    )
    async with session_factory() as session:
        from site_sentinel.db import Project, Target  # noqa: PLC0415

        project = await session.scalar(select(Project).where(Project.name == DEMO_PROJECT_NAME))
        assert project is not None
        target = await session.scalar(select(Target).where(Target.project_id == project.id))
        assert target is not None
        target_id = target.id
    first = await service.execute(await service.enqueue(target_id))
    assert first.status is ScanStatus.SUCCEEDED
    assert first.grade == "F"
    second = await service.execute(await service.enqueue(target_id))
    async with session_factory() as session:
        stored = (await session.scalars(select(Finding).where(Finding.scan_id == first.id))).all()
        assert {f.check_id for f in stored} >= EXPECTED_CHECKS
        head = await session.get(Scan, second.id)
        base = await session.get(Scan, first.id)
        assert head is not None
        diff = await scan_diff(session, base, head)
    assert not diff.new
    assert not diff.fixed
    assert diff.unchanged


async def test_seed_leaves_target_unverified_when_proof_is_wrong(
    demo_url: str, session_factory: Sessions, local_settings: Settings
) -> None:
    async with PoliteClient(local_settings) as client:
        result = await seed_demo(
            session_factory,
            local_settings,
            email="demo@example.com",
            password="correct horse battery",
            target_url=demo_url,
            token="some-other-token-that-the-demo-does-not-serve",
            verifier=OwnershipVerifier(local_settings, client),
        )
    assert not result.verified
    assert "not verified" in result.detail
    unverified = await seed_demo(
        session_factory,
        local_settings,
        email="demo@example.com",
        password="correct horse battery",
        target_url=demo_url,
        token="x" * 40,
        verifier=None,
    )
    assert unverified.detail == "not verified (no verifier)"


def test_demo_handler_wire_behaviour(demo_url: str) -> None:
    with httpx.Client(base_url=demo_url, trust_env=False) as http:
        head = http.head("/")
        assert head.status_code == 200
        assert head.content == b""
        assert "Apache/2.2.15" in head.headers["server"]
        assert http.options("/").headers["allow"].count("TRACE") == 1
        trace = http.request("TRACE", "/x", headers={"X-Probe": "1"})
        assert "x-probe: 1" in trace.text.lower()
        assert http.get("/robots.txt").status_code == 200
        assert http.get("/nope").status_code == 404
        assert http.get("/crash").status_code == 500
        proof = http.get(f"/.well-known/sitesentinel-{DemoHandler.token}.txt")
        assert proof.text == DEMO_TOKEN
        reflected = http.get("/", headers={"Origin": "https://evil.invalid"})
        assert reflected.headers["access-control-allow-origin"] == "https://evil.invalid"
        redirect = http.get("/login?redirect=https://evil.invalid/", follow_redirects=False)
        assert redirect.headers["location"] == "https://evil.invalid/"


def test_cli_demo_seed_after_migrations(
    demo_url: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SENTINEL_DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path / 'demo.db'}")
    monkeypatch.setenv("SENTINEL_ALLOW_PRIVATE_TARGETS", "true")
    monkeypatch.setenv("SENTINEL_REQUESTS_PER_SECOND", "1000")
    monkeypatch.setenv("SENTINEL_BURST", "100")
    assert _cli(["db", "upgrade"])[0] == EXIT_OK
    argv = ["demo", "seed", "--target-url", demo_url]
    deps = CliDeps(environ={"SENTINEL_NEW_USER_PASSWORD": "correct horse battery"})
    out = io.StringIO()
    assert main(argv, deps=deps, stdout=out, stderr=io.StringIO()) == EXIT_OK
    assert "created" in out.getvalue()
    out = io.StringIO()
    assert main(argv, deps=deps, stdout=out, stderr=io.StringIO()) == EXIT_OK
    assert "already existed" in out.getvalue()

    monkeypatch.setenv("SENTINEL_ENVIRONMENT", "production")
    monkeypatch.setenv("SENTINEL_ALLOW_PRIVATE_TARGETS", "false")
    monkeypatch.setenv("SENTINEL_SECRET_KEY", "k" * 40)
    err = io.StringIO()
    assert main(argv, deps=deps, stdout=io.StringIO(), stderr=err) == EXIT_USAGE
    assert "production" in err.getvalue()
