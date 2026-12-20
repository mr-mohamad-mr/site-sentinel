"""DB-backed queue, scheduler, stale-lease recovery and post-scan notifications."""

from __future__ import annotations

import asyncio
import json
from datetime import timedelta
from email.message import EmailMessage

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from site_sentinel.config import Settings
from site_sentinel.db import Finding, NotificationChannel, Scan, Target
from site_sentinel.db.base import utcnow
from site_sentinel.diffing import ScanDiff
from site_sentinel.domain import Category, NotificationKind, ScanStatus, Severity
from site_sentinel.engine.dns import StaticDnsResolver
from site_sentinel.engine.http import PoliteClient
from site_sentinel.engine.netguard import BlockedAddressError
from site_sentinel.notify import Notifier, sign_payload
from site_sentinel.scanning import ScanAlreadyActiveError, ScanHook, ScanService
from site_sentinel.targets import TargetService
from site_sentinel.worker import Worker
from tests.conftest import FakeTlsProbe, public_resolver

pytestmark = pytest.mark.integration
Sessions = async_sessionmaker[AsyncSession]


def _service(
    sessions: Sessions,
    settings: Settings,
    probe: FakeTlsProbe,
    on_complete: ScanHook | None = None,
) -> ScanService:
    return ScanService(
        sessions,
        settings,
        client_factory=lambda s: PoliteClient(s, resolver=public_resolver),
        tls_probe_factory=lambda _s: probe,
        dns_factory=lambda _s: StaticDnsResolver(),
        on_complete=on_complete,
    )


async def _verified_target(
    sessions: Sessions, settings: Settings, url: str = "https://example.com"
) -> int:
    async with sessions() as session, session.begin():
        svc = TargetService(session, settings)
        project = await svc.create_project(f"p-{url}")
        target = await svc.add_target(project.id, url)
        target.verified_at = utcnow()
        return target.id


async def test_claim_is_exclusive_between_workers(
    session_factory: Sessions, settings: Settings, tls_probe: FakeTlsProbe
) -> None:
    service = _service(session_factory, settings, tls_probe)
    scan_id = await service.enqueue(await _verified_target(session_factory, settings))
    a = Worker(session_factory, settings, service, worker_id="a")
    b = Worker(session_factory, settings, service, worker_id="b")
    claims = await asyncio.gather(a.claim(), b.claim())
    assert sorted(claims, key=lambda c: c is None) == [scan_id, None]
    assert await a.claim() is None  # nothing left
    with pytest.raises(ScanAlreadyActiveError):
        await service.enqueue((await _scan(session_factory, scan_id)).target_id)


async def _scan(sessions: Sessions, scan_id: int) -> Scan:
    async with sessions() as session:
        scan = await session.get(Scan, scan_id)
        assert scan is not None
        return scan


async def test_stale_leases_are_requeued_then_dead_lettered(
    session_factory: Sessions, settings: Settings, tls_probe: FakeTlsProbe
) -> None:
    service = _service(session_factory, settings, tls_probe)
    scan_id = await service.enqueue(await _verified_target(session_factory, settings))
    long_ago = utcnow() - timedelta(minutes=settings.scan_lease_minutes + 5)
    async with session_factory() as session, session.begin():
        scan = await session.get(Scan, scan_id)
        assert scan is not None
        scan.status, scan.locked_by, scan.locked_at, scan.attempts = (
            ScanStatus.RUNNING,
            "dead-worker",
            long_ago,
            1,
        )
    worker = Worker(session_factory, settings, service, worker_id="w")
    assert await worker.recover_stale() == (1, 0)
    assert (await _scan(session_factory, scan_id)).status is ScanStatus.QUEUED

    async with session_factory() as session, session.begin():
        scan = await session.get(Scan, scan_id)
        assert scan is not None
        scan.locked_by, scan.locked_at, scan.attempts = "dead-worker", long_ago, 2
    assert await worker.recover_stale() == (0, 1)
    failed = await _scan(session_factory, scan_id)
    assert failed.status is ScanStatus.FAILED
    assert failed.error == "worker lease expired after 2 attempt(s)"


@respx.mock
async def test_scheduler_enqueues_due_targets_once(
    session_factory: Sessions, settings: Settings, tls_probe: FakeTlsProbe
) -> None:
    target_id = await _verified_target(session_factory, settings)
    async with session_factory() as session, session.begin():
        target = await session.get(Target, target_id)
        assert target is not None
        target.scan_interval_hours = 6
        target.next_scan_at = utcnow() - timedelta(minutes=1)
    service = _service(session_factory, settings, tls_probe)
    worker = Worker(session_factory, settings, service, worker_id="w")
    assert await worker.schedule_due() == 1
    assert await worker.schedule_due() == 0  # next_scan_at moved forward
    async with session_factory() as session:
        target = await session.get(Target, target_id)
        assert target is not None
        assert target.next_scan_at is not None
        assert target.next_scan_at > utcnow() + timedelta(hours=5)

    respx.get("https://example.com/").respond(200, headers={"Content-Type": "text/html"})
    respx.route(host="example.com").respond(404)
    stats = await worker.run_once()
    assert (stats.executed, stats.scheduled) == (1, 0)
    assert (await worker.run_once()).executed == 0
    async with session_factory() as session:
        (scan,) = (await session.scalars(select(Scan))).all()
        assert scan.status is ScanStatus.SUCCEEDED
        assert scan.locked_by is None
    # Execution is idempotent: re-running a finished scan changes nothing.
    again = await service.execute(scan.id)
    assert again.status is ScanStatus.SUCCEEDED


async def test_run_forever_stops_promptly(
    session_factory: Sessions, settings: Settings, tls_probe: FakeTlsProbe
) -> None:
    fast = settings.model_copy(update={"worker_poll_seconds": 0.01})
    worker = Worker(session_factory, fast, _service(session_factory, fast, tls_probe))
    stop = asyncio.Event()
    task = asyncio.create_task(worker.run_forever(stop))
    await asyncio.sleep(0.05)
    stop.set()
    await asyncio.wait_for(task, timeout=2)
    assert worker.worker_id


def _finding(scan_id: int, severity: Severity, title: str) -> Finding:
    return Finding(
        scan_id=scan_id,
        check_id="headers.csp",
        fingerprint=title.ljust(64, "0")[:64],
        title=title,
        severity=severity,
        category=Category.HEADERS,
        url="https://example.com/",
        remediation="r",
        evidence={},
    )


async def _notification_fixture(
    sessions: Sessions, settings: Settings, channels: list[NotificationChannel]
) -> tuple[int, list[Finding]]:
    target_id = await _verified_target(sessions, settings)
    async with sessions() as session, session.begin():
        target = await session.get(Target, target_id)
        assert target is not None
        for channel in channels:
            channel.project_id = target.project_id
            session.add(channel)
        scan = Scan(target_id=target_id, status=ScanStatus.SUCCEEDED, grade="C", score=72)
        session.add(scan)
        await session.flush()
        findings = [
            _finding(scan.id, Severity.HIGH, "high one"),
            _finding(scan.id, Severity.LOW, "low one"),
        ]
        session.add_all(findings)
        return scan.id, findings


async def test_webhook_is_signed_filtered_and_never_redirected(
    session_factory: Sessions, settings: Settings
) -> None:
    channel = NotificationChannel(
        kind=NotificationKind.WEBHOOK,
        destination="https://hooks.example.com/in",
        secret="s3cret",
        min_severity=Severity.HIGH,
    )
    scan_id, findings = await _notification_fixture(session_factory, settings, [channel])
    captured: list[httpx.Request] = []

    def receive(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(204)

    transport = httpx.MockTransport(receive)
    notifier = Notifier(session_factory, settings, transport=transport, resolver=public_resolver)
    await notifier(scan_id, ScanDiff(new=findings, fixed=[], unchanged=[]))
    (request,) = captured
    body = json.loads(request.content)
    assert [f["title"] for f in body["new_findings"]] == ["high one"]  # LOW filtered out
    assert body["grade"] == "C"
    assert request.headers["x-sitesentinel-signature"] == sign_payload("s3cret", request.content)
    assert notifier.sent == [("webhook", "https://hooks.example.com/in")]

    captured.clear()
    await notifier(scan_id, ScanDiff(new=[findings[1]], fixed=[], unchanged=[]))
    assert captured == []  # nothing at or above HIGH -> no call


async def test_webhook_ssrf_guard_and_failures_are_contained(
    session_factory: Sessions, settings: Settings
) -> None:
    channel = NotificationChannel(
        kind=NotificationKind.WEBHOOK,
        destination="http://169.254.169.254/latest",
        min_severity=Severity.LOW,
    )
    scan_id, findings = await _notification_fixture(session_factory, settings, [channel])
    hit: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        hit.append(request)
        return httpx.Response(200)

    transport = httpx.MockTransport(record)
    notifier = Notifier(session_factory, settings, transport=transport)
    await notifier(scan_id, ScanDiff(new=findings))  # logged, not raised
    assert hit == []
    assert notifier.sent == []
    with pytest.raises(BlockedAddressError):
        await notifier._webhook(channel, {"event": "scan.completed"})


async def test_email_requires_smtp_configuration(
    session_factory: Sessions, settings: Settings
) -> None:
    channel = NotificationChannel(
        kind=NotificationKind.EMAIL, destination="sec@example.com", min_severity=Severity.LOW
    )
    scan_id, findings = await _notification_fixture(session_factory, settings, [channel])
    outbox: list[EmailMessage] = []

    def fake_smtp(_settings: Settings, message: EmailMessage) -> None:
        outbox.append(message)

    unconfigured = Notifier(session_factory, settings, smtp_sender=fake_smtp)
    await unconfigured(scan_id, ScanDiff(new=findings))
    assert outbox == []

    smtp = settings.model_copy(
        update={"smtp_host": "smtp.example.com", "smtp_from": "s@example.com"}
    )
    configured = Notifier(session_factory, smtp, smtp_sender=fake_smtp)
    await configured(scan_id, ScanDiff(new=findings))
    (message,) = outbox
    assert message["To"] == "sec@example.com"
    assert "2 new finding(s)" in message["Subject"]
    assert "[HIGH] high one" in message.get_content()
    await configured(9999, ScanDiff())  # unknown scan: silently ignored


@respx.mock
async def test_scan_completion_triggers_hook_and_hook_errors_do_not_fail_scans(
    session_factory: Sessions, settings: Settings, tls_probe: FakeTlsProbe
) -> None:
    respx.get("https://example.com/").respond(200, headers={"Content-Type": "text/html"})
    respx.route(host="example.com").respond(404)
    calls: list[tuple[int, int]] = []

    async def hook(scan_id: int, diff: ScanDiff[Finding]) -> None:
        calls.append((scan_id, len(diff.new)))
        raise RuntimeError("receiver down")

    service = _service(session_factory, settings, tls_probe, on_complete=hook)
    scan = await service.execute(
        await service.enqueue(await _verified_target(session_factory, settings))
    )
    assert scan.status is ScanStatus.SUCCEEDED
    assert calls
    assert calls[0][1] > 0
