"""One scan of one origin: context + runner + scoring. Shared by the worker and the CLI."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from site_sentinel.checks.registry import CheckRegistry
from site_sentinel.config import Settings
from site_sentinel.domain import FindingDraft
from site_sentinel.engine.context import ScanContext
from site_sentinel.engine.dns import DnsResolver
from site_sentinel.engine.http import PoliteClient
from site_sentinel.engine.runner import CheckRunner
from site_sentinel.engine.tls import TlsProbe
from site_sentinel.scoring import ScoreCard, score_findings

__all__ = ["ScanOutcome", "run_scan"]


@dataclass
class ScanOutcome:
    base_url: str
    started_at: datetime
    finished_at: datetime
    checks_run: list[str]
    findings: list[FindingDraft]
    errors: dict[str, str]
    score: ScoreCard
    request_count: int
    durations_ms: dict[str, int] = field(default_factory=dict)


async def run_scan(  # noqa: PLR0913 - explicit collaborators keep the engine testable
    base_url: str,
    settings: Settings,
    *,
    client: PoliteClient,
    tls_probe: TlsProbe,
    dns: DnsResolver,
    registry: CheckRegistry,
    only: Iterable[str] | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> ScanOutcome:
    """Run the selected checks against ``base_url``.

    The caller is responsible for ownership: this function must only be reached after the
    target's verification has been checked (ScanService and the CLI both enforce it).
    """
    selected = registry.select(only)
    started = clock()
    ctx = ScanContext(
        base_url=base_url,
        client=client,
        settings=settings,
        tls_probe=tls_probe,
        dns=dns,
        clock=clock,
    )
    runner = CheckRunner(registry, timeout_seconds=settings.check_timeout_seconds)
    report = await runner.run(ctx, only=[c.id for c in selected])
    return ScanOutcome(
        base_url=base_url,
        started_at=started,
        finished_at=clock(),
        checks_run=[c.id for c in selected],
        findings=report.findings,
        errors=report.errors,
        # A category whose checks all crashed was not really checked: leave it ungraded.
        score=score_findings(
            report.findings, {c.category for c in selected if c.id not in report.errors}
        ),
        request_count=client.request_count,
        durations_ms=report.durations_ms,
    )
