"""Background worker: a DB-backed queue with leases, plus the re-scan scheduler.

No broker is required (PostgreSQL or SQLite is the queue), following python-background-jobs:

* the API returns immediately with a queued scan id; the worker does the slow part;
* a claim is an atomic ``UPDATE ... WHERE status='queued' AND locked_by IS NULL`` that only
  one worker can win, so delivery is at-least-once and execution is idempotent
  (``ScanService.execute`` returns finished scans unchanged);
* a lease that outlives ``scan_lease_minutes`` (crashed worker) is requeued until
  ``scan_max_attempts`` is reached, then the scan fails with a clear error (dead letter);
* the scheduler enqueues verified targets whose ``next_scan_at`` has passed, never
  duplicating a scan that is already queued or running.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import socket
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from site_sentinel.config import Settings
from site_sentinel.db.base import utcnow
from site_sentinel.db.models import Scan, Target
from site_sentinel.domain import ScanStatus
from site_sentinel.scanning import ScanAlreadyActiveError, ScanService

__all__ = ["Worker", "WorkerStats", "default_worker_id"]

logger = logging.getLogger(__name__)


def default_worker_id() -> str:
    return f"{socket.gethostname()}:{os.getpid()}"[:64]


@dataclass
class WorkerStats:
    scheduled: int = 0
    requeued: int = 0
    dead_lettered: int = 0
    executed: int = 0


class Worker:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings,
        scans: ScanService,
        *,
        worker_id: str | None = None,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._sessions = session_factory
        self._settings = settings
        self._scans = scans
        self.worker_id = worker_id or default_worker_id()
        self._clock = clock

    async def schedule_due(self) -> int:
        """Enqueue scans for verified targets whose next scheduled scan is due."""
        now = self._clock()
        async with self._sessions() as session:
            due = list(
                await session.scalars(
                    select(Target.id).where(
                        Target.scan_interval_hours.is_not(None),
                        Target.verified_at.is_not(None),
                        Target.next_scan_at.is_not(None),
                        Target.next_scan_at <= now,
                    )
                )
            )
        created = 0
        for target_id in due:
            try:
                await self._scans.enqueue(target_id)
                created += 1
            except ScanAlreadyActiveError:
                pass
            async with self._sessions() as session, session.begin():
                target = await session.get(Target, target_id)
                if target is not None and target.scan_interval_hours:
                    target.next_scan_at = now + timedelta(hours=target.scan_interval_hours)
        return created

    async def recover_stale(self) -> tuple[int, int]:
        """Requeue scans whose lease expired; fail them once attempts are exhausted."""
        cutoff = self._clock() - timedelta(minutes=self._settings.scan_lease_minutes)
        requeued = failed = 0
        async with self._sessions() as session, session.begin():
            stale = await session.scalars(
                select(Scan).where(
                    Scan.locked_by.is_not(None),
                    Scan.locked_at.is_not(None),
                    Scan.locked_at < cutoff,
                    Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
                )
            )
            for scan in stale:
                scan.locked_by = None
                scan.locked_at = None
                if scan.attempts >= self._settings.scan_max_attempts:
                    scan.status = ScanStatus.FAILED
                    scan.error = f"worker lease expired after {scan.attempts} attempt(s)"
                    scan.finished_at = self._clock()
                    failed += 1
                else:
                    scan.status = ScanStatus.QUEUED
                    requeued += 1
        return requeued, failed

    async def claim(self) -> int | None:
        """Atomically take the oldest queued scan, or return ``None``."""
        async with self._sessions() as session:
            candidates = list(
                await session.scalars(
                    select(Scan.id)
                    .where(Scan.status == ScanStatus.QUEUED, Scan.locked_by.is_(None))
                    .order_by(Scan.created_at, Scan.id)
                    .limit(5)
                )
            )
            for scan_id in candidates:
                result = await session.execute(
                    update(Scan)
                    .where(
                        Scan.id == scan_id,
                        Scan.status == ScanStatus.QUEUED,
                        Scan.locked_by.is_(None),
                    )
                    .values(locked_by=self.worker_id, locked_at=self._clock())
                    .execution_options(synchronize_session=False)
                )
                await session.commit()
                if getattr(result, "rowcount", 0) == 1:
                    return scan_id
        return None

    async def run_once(self) -> WorkerStats:
        stats = WorkerStats()
        stats.requeued, stats.dead_lettered = await self.recover_stale()
        stats.scheduled = await self.schedule_due()
        scan_id = await self.claim()
        if scan_id is not None:
            logger.info("worker %s executing scan %s", self.worker_id, scan_id)
            await self._scans.execute(scan_id)
            stats.executed = 1
        return stats

    async def run_forever(self, stop: asyncio.Event) -> None:
        logger.info("worker %s started", self.worker_id)
        while not stop.is_set():
            try:
                stats = await self.run_once()
            except Exception:
                logger.exception("worker iteration failed")
                stats = WorkerStats()
            if stats.executed:
                continue  # drain the queue before sleeping
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=self._settings.worker_poll_seconds)
        logger.info("worker %s stopped", self.worker_id)
