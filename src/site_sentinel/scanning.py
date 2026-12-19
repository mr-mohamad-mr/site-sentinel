"""Scan orchestration: enqueue a scan for a verified target, then execute and persist it."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from site_sentinel.checks.registry import CheckRegistry, default_registry
from site_sentinel.config import Settings
from site_sentinel.db.base import utcnow
from site_sentinel.db.models import Finding, Scan
from site_sentinel.domain import ScanStatus
from site_sentinel.engine.context import ScanContext
from site_sentinel.engine.http import PoliteClient
from site_sentinel.engine.runner import CheckRunner
from site_sentinel.engine.tls import SocketTlsProbe, TlsProbe
from site_sentinel.targets.service import TargetNotVerifiedError, TargetService

__all__ = ["ScanNotFoundError", "ScanService"]

logger = logging.getLogger(__name__)

ClientFactory = Callable[[Settings], PoliteClient]
TlsProbeFactory = Callable[[Settings], TlsProbe]


class ScanNotFoundError(LookupError):
    pass


def _default_tls_probe(settings: Settings) -> TlsProbe:
    return SocketTlsProbe(
        timeout=settings.request_timeout_seconds,
        allow_private=settings.allow_private_targets,
    )


class ScanService:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings,
        *,
        registry: CheckRegistry = default_registry,
        client_factory: ClientFactory = PoliteClient,
        tls_probe_factory: TlsProbeFactory = _default_tls_probe,
    ) -> None:
        self._sessions = session_factory
        self._settings = settings
        self._registry = registry
        self._client_factory = client_factory
        self._tls_probe_factory = tls_probe_factory

    async def enqueue(self, target_id: int) -> int:
        async with self._sessions() as session, session.begin():
            target = await TargetService(session, self._settings).get(target_id)
            TargetService.require_verified(target)
            scan = Scan(target_id=target.id, status=ScanStatus.QUEUED)
            session.add(scan)
            await session.flush()
            return scan.id

    async def execute(self, scan_id: int, *, only: Iterable[str] | None = None) -> Scan:
        async with self._sessions() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None:
                raise ScanNotFoundError(scan_id)
            target = await TargetService(session, self._settings).get(scan.target_id)
            try:
                # Re-checked at execution time: verification may have been revoked meanwhile.
                TargetService.require_verified(target)
            except TargetNotVerifiedError as exc:
                return await self._fail(session, scan, str(exc))
            scan.status = ScanStatus.RUNNING
            scan.started_at = utcnow()
            await session.commit()
            base_url = target.base_url

            try:
                async with self._client_factory(self._settings) as client:
                    ctx = ScanContext(
                        base_url=base_url,
                        client=client,
                        settings=self._settings,
                        tls_probe=self._tls_probe_factory(self._settings),
                    )
                    runner = CheckRunner(
                        self._registry, timeout_seconds=self._settings.check_timeout_seconds
                    )
                    report = await runner.run(ctx, only=only)
            except Exception as exc:
                logger.exception("scan %s failed", scan_id)
                return await self._fail(session, scan, f"{type(exc).__name__}: {exc}")

            session.add_all(
                Finding(
                    scan_id=scan.id,
                    check_id=f.check_id,
                    title=f.title,
                    severity=f.severity,
                    category=f.category,
                    url=f.url,
                    remediation=f.remediation,
                    cwe=f.cwe,
                    owasp=f.owasp,
                    evidence=f.evidence,
                )
                for f in report.findings
            )
            scan.check_errors = report.errors
            scan.status = ScanStatus.SUCCEEDED
            scan.finished_at = utcnow()
            await session.commit()
            return scan

    @staticmethod
    async def _fail(session: AsyncSession, scan: Scan, error: str) -> Scan:
        scan.status = ScanStatus.FAILED
        scan.error = error[:2000]
        scan.finished_at = utcnow()
        await session.commit()
        return scan
