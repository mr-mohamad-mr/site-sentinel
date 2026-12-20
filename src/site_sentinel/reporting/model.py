"""A storage-independent view of one scan, built from a CLI run or from database rows."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from site_sentinel import __version__
from site_sentinel.db.models import Finding, Scan, Target
from site_sentinel.domain import Category, FindingDraft, Severity
from site_sentinel.engine.execute import ScanOutcome

__all__ = ["ReportFinding", "ScanReport"]


@dataclass(frozen=True, slots=True)
class ReportFinding:
    check_id: str
    title: str
    severity: Severity
    category: Category
    url: str
    remediation: str
    fingerprint: str
    cwe: int | None = None
    owasp: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_draft(cls, draft: FindingDraft) -> ReportFinding:
        return cls(
            check_id=draft.check_id,
            title=draft.title,
            severity=draft.severity,
            category=draft.category,
            url=draft.url,
            remediation=draft.remediation,
            fingerprint=draft.fingerprint,
            cwe=draft.cwe,
            owasp=draft.owasp,
            evidence=dict(draft.evidence),
        )

    @classmethod
    def from_row(cls, row: Finding) -> ReportFinding:
        return cls(
            check_id=row.check_id,
            title=row.title,
            severity=row.severity,
            category=row.category,
            url=row.url,
            remediation=row.remediation,
            fingerprint=row.fingerprint,
            cwe=row.cwe,
            owasp=row.owasp,
            evidence=dict(row.evidence or {}),
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category.value,
            "url": self.url,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "fingerprint": self.fingerprint,
        }


def _sorted(findings: list[ReportFinding]) -> list[ReportFinding]:
    return sorted(findings, key=lambda f: (-f.severity.rank, f.check_id, f.title))


@dataclass(frozen=True)
class ScanReport:
    target: str
    status: str
    score: int | None
    grade: str | None
    categories: dict[str, Any]
    findings: list[ReportFinding]
    checks_run: list[str]
    check_errors: dict[str, str]
    started_at: datetime | None = None
    finished_at: datetime | None = None
    scan_id: int | None = None
    tool_version: str = __version__
    generated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @classmethod
    def from_outcome(cls, outcome: ScanOutcome) -> ScanReport:
        card = outcome.score.as_dict()
        categories = card["categories"]
        return cls(
            target=outcome.base_url,
            status="succeeded",
            score=outcome.score.score,
            grade=outcome.score.grade,
            categories=categories if isinstance(categories, dict) else {},
            findings=_sorted([ReportFinding.from_draft(f) for f in outcome.findings]),
            checks_run=list(outcome.checks_run),
            check_errors=dict(outcome.errors),
            started_at=outcome.started_at,
            finished_at=outcome.finished_at,
        )

    @classmethod
    def from_scan(cls, scan: Scan, target: Target, findings: list[Finding]) -> ScanReport:
        return cls(
            target=target.base_url,
            status=scan.status.value,
            score=scan.score,
            grade=scan.grade,
            categories=dict(scan.category_scores or {}),
            findings=_sorted([ReportFinding.from_row(f) for f in findings]),
            checks_run=list(scan.checks_run or []),
            check_errors=dict(scan.check_errors or {}),
            started_at=scan.started_at,
            finished_at=scan.finished_at,
            scan_id=scan.id,
        )

    def counts(self) -> dict[str, int]:
        return {s.value: sum(1 for f in self.findings if f.severity is s) for s in Severity}

    def worst(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)
