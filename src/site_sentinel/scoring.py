"""A-F grades per category and overall.

Each category starts at 100 and loses points per finding (critical 40, high 25, medium 10,
low 3, info 0), floored at 0. The overall score is the mean of the categories that were
checked, then capped by the worst finding so a single critical issue can never hide behind
good headers: any critical caps the overall score at 39 (F), any high at 79 (C).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Protocol

from site_sentinel.domain import Category, Severity

__all__ = ["PENALTIES", "CategoryScore", "ScoreCard", "grade_for", "score_findings"]

PENALTIES: dict[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 25,
    Severity.MEDIUM: 10,
    Severity.LOW: 3,
    Severity.INFO: 0,
}
_CAPS: dict[Severity, int] = {Severity.CRITICAL: 39, Severity.HIGH: 79}
_GRADES = ((90, "A"), (80, "B"), (70, "C"), (60, "D"))


class Scorable(Protocol):
    @property
    def severity(self) -> Severity: ...

    @property
    def category(self) -> Category: ...


def grade_for(score: int) -> str:
    for floor, letter in _GRADES:
        if score >= floor:
            return letter
    return "F"


@dataclass(frozen=True, slots=True)
class CategoryScore:
    score: int
    grade: str
    counts: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ScoreCard:
    score: int
    grade: str
    categories: dict[str, CategoryScore]

    def as_dict(self) -> dict[str, object]:
        return {
            "score": self.score,
            "grade": self.grade,
            "categories": {
                name: {"score": c.score, "grade": c.grade, "counts": dict(c.counts)}
                for name, c in self.categories.items()
            },
        }


def score_findings(findings: Iterable[Scorable], checked: Iterable[Category]) -> ScoreCard:
    """Score ``findings``; ``checked`` lists the categories whose checks actually ran."""
    items = list(findings)
    categories = sorted({*checked, *(f.category for f in items)}, key=lambda c: c.value)
    per_category: dict[str, CategoryScore] = {}
    for category in categories:
        mine = [f for f in items if f.category is category]
        counts = {s.value: sum(1 for f in mine if f.severity is s) for s in Severity}
        score = max(0, 100 - sum(PENALTIES[f.severity] for f in mine))
        per_category[category.value] = CategoryScore(
            score=score, grade=grade_for(score), counts={k: v for k, v in counts.items() if v}
        )
    overall = (
        round(sum(c.score for c in per_category.values()) / len(per_category))
        if per_category
        else 100
    )
    for severity, cap in _CAPS.items():
        if any(f.severity is severity for f in items):
            overall = min(overall, cap)
    return ScoreCard(score=overall, grade=grade_for(overall), categories=per_category)
