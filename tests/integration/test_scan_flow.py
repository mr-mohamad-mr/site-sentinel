"""Ownership-first scan flow end to end against mocked HTTP and a fake TLS probe."""

from __future__ import annotations

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from site_sentinel.checks import default_registry
from site_sentinel.config import Settings
from site_sentinel.db import Finding, Scan
from site_sentinel.domain import ScanStatus, Severity, VerificationMethod
from site_sentinel.engine.dns import StaticDnsResolver
from site_sentinel.engine.http import PoliteClient
from site_sentinel.scanning import ScanNotFoundError, ScanService
from site_sentinel.targets import (
    TargetNotFoundError,
    TargetNotVerifiedError,
    TargetService,
    VerificationFailedError,
)
from site_sentinel.verification import OwnershipVerifier, well_known_path
from tests.conftest import FakeTlsProbe, public_resolver

pytestmark = pytest.mark.integration
Sessions = async_sessionmaker[AsyncSession]


def _service(sessions: Sessions, settings: Settings, probe: FakeTlsProbe) -> ScanService:
    return ScanService(
        sessions,
        settings,
        client_factory=lambda s: PoliteClient(s, resolver=public_resolver),
        tls_probe_factory=lambda _s: probe,
        dns_factory=lambda _s: StaticDnsResolver(),
    )


async def _target(sessions: Sessions, settings: Settings) -> tuple[int, str]:
    async with sessions() as session, session.begin():
        svc = TargetService(session, settings)
        project = await svc.create_project("  Demo  ")
        target = await svc.add_target(project.id, "https://Example.com/login?next=/")
        again = await svc.add_target(project.id, "https://example.com")
        assert again.id == target.id, "same origin must not create a duplicate target"
        assert project.name == "Demo"
        return target.id, target.verification_token


async def _verify_by_file(
    sessions: Sessions, settings: Settings, target_id: int, token: str
) -> None:
    respx.get(f"https://example.com{well_known_path(token)}").respond(200, text=token)
    async with (
        sessions() as session,
        session.begin(),
        PoliteClient(settings, resolver=public_resolver) as client,
    ):
        target = await TargetService(session, settings).verify(
            target_id, VerificationMethod.WELL_KNOWN_FILE, OwnershipVerifier(settings, client)
        )
        assert target.is_verified
        assert target.verification_method is VerificationMethod.WELL_KNOWN_FILE


@respx.mock
async def test_unverified_targets_cannot_be_scanned(
    session_factory: Sessions, settings: Settings, tls_probe: FakeTlsProbe
) -> None:
    target_id, token = await _target(session_factory, settings)
    service = _service(session_factory, settings, tls_probe)
    with pytest.raises(TargetNotVerifiedError):
        await service.enqueue(target_id)

    respx.get(f"https://example.com{well_known_path(token)}").respond(200, text="nope")
    async with (
        session_factory() as session,
        PoliteClient(settings, resolver=public_resolver) as client,
    ):
        with pytest.raises(VerificationFailedError, match="does not match"):
            await TargetService(session, settings).verify(
                target_id, VerificationMethod.WELL_KNOWN_FILE, OwnershipVerifier(settings, client)
            )


@respx.mock
async def test_verified_target_scan_persists_findings(
    session_factory: Sessions, settings: Settings, tls_probe: FakeTlsProbe
) -> None:
    target_id, token = await _target(session_factory, settings)
    await _verify_by_file(session_factory, settings, target_id, token)
    respx.get("https://example.com/").respond(
        200,
        headers=[("Content-Type", "text/html"), ("Set-Cookie", "sessionid=x; Path=/")],
        text="<html></html>",
    )
    # Everything else the probes ask for (robots.txt, exposure probes, ...) does not exist.
    respx.route(host="example.com").respond(404)
    service = _service(session_factory, settings, tls_probe)
    scan_id = await service.enqueue(target_id)
    scan = await service.execute(scan_id)
    assert scan.status is ScanStatus.SUCCEEDED
    assert scan.check_errors == {}
    assert scan.started_at is not None
    assert scan.finished_at is not None

    async with session_factory() as session:
        rows = (await session.scalars(select(Finding).where(Finding.scan_id == scan_id))).all()
    check_ids = {r.check_id for r in rows}
    assert {"headers.csp", "headers.framing", "tls.hsts", "cookies.attributes"} <= check_ids
    assert all(r.severity in set(Severity) for r in rows)
    assert all(r.evidence.get("value") != "x" for r in rows)
    # The plain root page was fetched once even though many checks inspected it
    # (CORS probes send their own Origin header and TRACE/OPTIONS use other methods).
    plain_root = [
        c
        for c in respx.calls
        if c.request.method == "GET"
        and c.request.url.path == "/"
        and "origin" not in c.request.headers
    ]
    assert len(plain_root) == 1
    assert scan.score is not None
    assert scan.grade in {"A", "B", "C", "D", "F"}
    assert scan.checks_run == sorted(scan.checks_run)
    assert all(len(r.fingerprint) == 64 for r in rows)


@respx.mock
async def test_scan_fails_cleanly_if_verification_is_revoked(
    session_factory: Sessions, settings: Settings, tls_probe: FakeTlsProbe
) -> None:
    target_id, token = await _target(session_factory, settings)
    await _verify_by_file(session_factory, settings, target_id, token)
    service = _service(session_factory, settings, tls_probe)
    scan_id = await service.enqueue(target_id)
    async with session_factory() as session, session.begin():
        revoked = await TargetService(session, settings).revoke(target_id)
        assert revoked.verification_token != token, "revocation must rotate the token"
    scan = await service.execute(scan_id)
    assert scan.status is ScanStatus.FAILED
    assert scan.error is not None
    assert "has not proven ownership" in scan.error


@respx.mock
async def test_check_errors_are_recorded_not_fatal(
    session_factory: Sessions, settings: Settings, tls_probe: FakeTlsProbe
) -> None:
    target_id, token = await _target(session_factory, settings)
    await _verify_by_file(session_factory, settings, target_id, token)
    respx.get("https://example.com/").mock(side_effect=httpx.ConnectError("refused"))
    service = _service(session_factory, settings, tls_probe)
    scan = await service.execute(await service.enqueue(target_id))
    assert scan.status is ScanStatus.SUCCEEDED
    assert "headers.csp" in scan.check_errors
    assert "tls.certificate" not in scan.check_errors  # TLS probe path still worked
    assert len(default_registry) >= 10


async def test_unknown_ids(
    session_factory: Sessions, settings: Settings, tls_probe: FakeTlsProbe
) -> None:
    service = _service(session_factory, settings, tls_probe)
    with pytest.raises(ScanNotFoundError):
        await service.execute(9999)
    with pytest.raises(TargetNotFoundError):
        await service.enqueue(9999)


async def test_scan_engine_crash_marks_scan_failed(
    session_factory: Sessions, settings: Settings, tls_probe: FakeTlsProbe
) -> None:
    async with session_factory() as session, session.begin():
        svc = TargetService(session, settings)
        project = await svc.create_project("p")
        target = await svc.add_target(project.id, "https://example.com")
        target.verified_at = target.created_at
        target_id = target.id

    def broken_factory(_s: Settings) -> PoliteClient:
        raise RuntimeError("no network stack")

    service = ScanService(
        session_factory,
        settings,
        client_factory=broken_factory,
        tls_probe_factory=lambda _s: tls_probe,
    )
    scan = await service.execute(await service.enqueue(target_id))
    assert scan.status is ScanStatus.FAILED
    assert scan.error == "RuntimeError: no network stack"
    async with session_factory() as session:
        stored = await session.get(Scan, scan.id)
        assert stored is not None
        assert stored.status is ScanStatus.FAILED


async def test_sqlite_enforces_foreign_keys_and_cascades(
    session_factory: Sessions, settings: Settings
) -> None:
    from site_sentinel.db import Project, Target  # noqa: PLC0415

    async with session_factory() as session, session.begin():
        svc = TargetService(session, settings)
        project = await svc.create_project("cascade")
        await svc.add_target(project.id, "https://example.com")
        project_id = project.id
    async with session_factory() as session, session.begin():
        stored = await session.get(Project, project_id)
        assert stored is not None
        await session.delete(stored)
    async with session_factory() as session:
        assert (await session.scalars(select(Target))).all() == []
