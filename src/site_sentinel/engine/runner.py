"""Runs registered checks concurrently, isolating failures and enforcing per-check timeouts."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Iterable
from dataclasses import dataclass, field

from site_sentinel.checks.base import Check
from site_sentinel.checks.registry import CheckRegistry
from site_sentinel.domain import FindingDraft
from site_sentinel.engine.context import ScanContext

__all__ = ["CheckRunner", "RunReport"]

logger = logging.getLogger(__name__)


@dataclass
class RunReport:
    findings: list[FindingDraft] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    durations_ms: dict[str, int] = field(default_factory=dict)


class CheckRunner:
    def __init__(self, registry: CheckRegistry, *, timeout_seconds: float) -> None:
        self._registry = registry
        self._timeout = timeout_seconds

    async def run(self, ctx: ScanContext, *, only: Iterable[str] | None = None) -> RunReport:
        checks = self._registry.select(only)
        report = RunReport()
        results = await asyncio.gather(*(self._run_one(check, ctx) for check in checks))
        for check, (findings, error, duration) in zip(checks, results, strict=True):
            report.durations_ms[check.id] = duration
            if error is not None:
                report.errors[check.id] = error
            report.findings.extend(findings)
        report.findings.sort(key=lambda f: (-f.severity.rank, f.check_id, f.title))
        return report

    async def _run_one(
        self, check: Check, ctx: ScanContext
    ) -> tuple[list[FindingDraft], str | None, int]:
        started = time.perf_counter()
        try:
            async with asyncio.timeout(self._timeout):
                findings = list(await check.run(ctx))
        except TimeoutError:
            return [], f"timed out after {self._timeout:g}s", _ms(started)
        except Exception as exc:
            logger.warning("check %s failed: %s", check.id, exc, exc_info=True)
            return [], f"{type(exc).__name__}: {exc}", _ms(started)
        for finding in findings:
            if finding.check_id != check.id:
                msg = f"check {check.id} emitted a finding for {finding.check_id}"
                return [], msg, _ms(started)
        return findings, None, _ms(started)


def _ms(started: float) -> int:
    return round((time.perf_counter() - started) * 1000)
