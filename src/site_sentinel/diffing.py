"""Stable finding fingerprints and scan-to-scan diffs.

A fingerprint identifies "the same issue" across scans: check id + normalised URL +
title with digit runs collapsed (so "needs 12 lookups" and "needs 13 lookups" or a library
bumped from 1.12.4 to 1.12.5 but still vulnerable stay the same finding). It is also exported
as the SARIF ``partialFingerprints`` value so CI baselines line up with the dashboard.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar
from urllib.parse import urlsplit, urlunsplit

__all__ = ["ScanDiff", "diff_findings", "fingerprint"]

_DIGITS = re.compile(r"\d+")


def _normalise_url(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit(
        (parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, "")
    )


def fingerprint(check_id: str, url: str, title: str) -> str:
    material = "\x1f".join((check_id, _normalise_url(url), _DIGITS.sub("#", title.lower())))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


F = TypeVar("F")


def _fingerprint_of(item: Any) -> str:  # noqa: ANN401 - duck-typed: drafts and ORM rows
    return str(item.fingerprint)


@dataclass(frozen=True)
class ScanDiff(Generic[F]):
    new: list[F] = field(default_factory=list)
    fixed: list[F] = field(default_factory=list)
    unchanged: list[F] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.new or self.fixed)


def diff_findings(
    previous: Sequence[F],
    current: Sequence[F],
    *,
    key: Callable[[F], str] = _fingerprint_of,
) -> ScanDiff[F]:
    before = {key(f) for f in previous}
    after = {key(f) for f in current}
    return ScanDiff(
        new=[f for f in current if key(f) not in before],
        fixed=[f for f in previous if key(f) not in after],
        unchanged=[f for f in current if key(f) in before],
    )
