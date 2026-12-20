"""Scan orchestration: enqueue a scan for a verified target, then execute and persist it."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Iterable
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from site_sentinel.checks.registry import CheckRegistry, default_registry
from site_sentinel.config import Settings
from site_sentinel.db.base import utcnow
from site_sentinel.db.models import Finding, Scan, Target
from site_sentinel.diffing import ScanDiff, diff_findings
from site_sentinel.domain import ScanStatus
from site_sentinel.engine.dns import DnspythonResolver, DnsResolver
from site_sentinel.engine.execute import run_scan
from site_sentinel.engine.http import PoliteClient
from site_sentinel.engine.tls import SocketTlsProbe, TlsProbe
from site_sentinel.targets.service import TargetNotVerifiedError, TargetService

__all__ = [
    "ScanAlreadyActiveError",
    "ScanHook",
    "ScanNotFoundError",
    "ScanService",
    "previous_scan",
    "queue_scan",
    "scan_diff",
]

logger = logging.getLogger(__name__)

ClientFactory = Callable[[Settings], PoliteClient]
TlsProbeFactory = Callable[[Settings], TlsProbe]
DnsFactory = Callable[[Settings], DnsResolver]
# Called after a successful scan with (scan_id, diff against the previous scan).
ScanHook = Callable[[int, ScanDiff[Finding]], Awaitable[None]]

_TERMINAL = {ScanStatus.SUCCEEDED, ScanStatus.FAILED}


class ScanNotFoundError(LookupError):
    pass


class ScanAlreadyActiveError(RuntimeError):
    """A scan for this target is already queued or running (no duplicate work)."""


def _default_tls_probe(settings: Settings) -> TlsProbe:
    return SocketTlsProbe(
        timeout=settings.request_timeout_seconds,
        allow_private=settings.allow_private_targets,
    )


def _default_dns(_settings: Settings) -> DnsResolver:
    return DnspythonResolver()


async def previous_scan(session: AsyncSession, scan: Scan) -> Scan | None:
    """The target's latest successful scan created before ``scan``."""
    return await session.scalar(
        select(Scan)
        .where(
            Scan.target_id == scan.target_id,
            Scan.status == ScanStatus.SUCCEEDED,
            Scan.id != scan.id,
            Scan.created_at <= scan.created_at,
        )
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(1)
    )


async def scan_diff(session: AsyncSession, base: Scan | None, head: Scan) -> ScanDiff[Finding]:
    async def findings(scan: Scan | None) -> list[Finding]:
        if scan is None:
            return []
        return list(await session.scalars(select(Finding).where(Finding.scan_id == scan.id)))

    return diff_findings(await findings(base), await findings(head))


async def queue_scan(session: AsyncSession, target: Target) -> Scan:
    """Queue a scan of a verified target; refuses duplicates while one is queued or running."""
    TargetService.require_verified(target)
    active = await session.scalar(
        select(Scan.id).where(
            Scan.target_id == target.id,
            Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
        )
    )
    if active is not None:
        raise ScanAlreadyActiveError(f"scan {active} is already queued or running")
    scan = Scan(target_id=target.id, status=ScanStatus.QUEUED)
    session.add(scan)
    await session.flush()
    await session.refresh(scan)
    return scan


class ScanService:
    def __init__(  # noqa: PLR0913 - each collaborator is injectable for tests
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings,
        *,
        registry: CheckRegistry = default_registry,
        client_factory: ClientFactory = PoliteClient,
        tls_probe_factory: TlsProbeFactory = _default_tls_probe,
        dns_factory: DnsFactory = _default_dns,
        on_complete: ScanHook | None = None,
    ) -> None:
        self._sessions = session_factory
        self._settings = settings
        self._registry = registry
        self._client_factory = client_factory
        self._tls_probe_factory = tls_probe_factory
        self._dns_factory = dns_factory
        self._on_complete = on_complete

    async def enqueue(self, target_id: int) -> int:
        async with self._sessions() as session, session.begin():
            target = await TargetService(session, self._settings).get(target_id)
            scan = await queue_scan(session, target)
            return scan.id

    async def execute(self, scan_id: int, *, only: Iterable[str] | None = None) -> Scan:
        """Run a queued scan. Idempotent: a finished scan is returned unchanged."""
        async with self._sessions() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None:
                raise ScanNotFoundError(scan_id)
            if scan.status in _TERMINAL:
                return scan
            target = await TargetService(session, self._settings).get(scan.target_id)
            try:
                # Re-checked at execution time: verification may have been revoked meanwhile.
                TargetService.require_verified(target)
            except TargetNotVerifiedError as exc:
                return await self._fail(session, scan, str(exc))
            scan.status = ScanStatus.RUNNING
            scan.started_at = utcnow()
            scan.attempts += 1
            await session.commit()

            try:
                async with self._client_factory(self._settings) as client:
                    outcome = await run_scan(
                        target.base_url,
                        self._settings,
                        client=client,
                        tls_probe=self._tls_probe_factory(self._settings),
                        dns=self._dns_factory(self._settings),
                        registry=self._registry,
                        only=only,
                    )
            except Exception as exc:
                logger.exception("scan %s failed", scan_id)
                return await self._fail(session, scan, f"{type(exc).__name__}: {exc}")

            session.add_all(
                Finding(
                    scan_id=scan.id,
                    check_id=f.check_id,
                    fingerprint=f.fingerprint,
                    title=f.title[:300],
                    severity=f.severity,
                    category=f.category,
                    url=f.url[:2048],
                    remediation=f.remediation,
                    cwe=f.cwe,
                    owasp=f.owasp,
                    evidence=f.evidence,
                )
                for f in outcome.findings
            )
            scan.check_errors = outcome.errors
            scan.checks_run = outcome.checks_run
            scan.score = outcome.score.score
            scan.grade = outcome.score.grade
            scan.category_scores = outcome.score.as_dict()["categories"]  # type: ignore[assignment]
            scan.status = ScanStatus.SUCCEEDED
            scan.finished_at = utcnow()
            scan.locked_by = None
            if target.scan_interval_hours:
                target.next_scan_at = scan.finished_at + timedelta(hours=target.scan_interval_hours)
            await session.commit()
            diff = await scan_diff(session, await previous_scan(session, scan), scan)

        if self._on_complete is not None:
            try:
                await self._on_complete(scan.id, diff)
            except Exception:
                # A broken webhook must never turn a finished scan into a failed one.
                logger.exception("post-scan hook failed for scan %s", scan_id)
        return scan

    @staticmethod
    async def _fail(session: AsyncSession, scan: Scan, error: str) -> Scan:
        scan.status = ScanStatus.FAILED
        scan.error = error[:2000]
        scan.finished_at = utcnow()
        scan.locked_by = None
        await session.commit()
        return scan
