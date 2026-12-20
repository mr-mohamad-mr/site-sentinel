"""Core domain vocabulary shared by checks, the engine and persistence."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any

from site_sentinel.diffing import fingerprint

__all__ = [
    "Category",
    "FindingDraft",
    "NotificationKind",
    "Role",
    "ScanStatus",
    "Severity",
    "VerificationMethod",
]


class Severity(enum.StrEnum):
    """Finding severity, ordered from least to most serious."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: str) -> Severity:
        """Parse a user-supplied severity name (CLI/API thresholds), case-insensitively."""
        try:
            return cls(value.strip().lower())
        except ValueError:
            valid = ", ".join(s.value for s in cls)
            raise ValueError(f"unknown severity {value!r}; expected one of: {valid}") from None

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


_SEVERITY_RANK: dict[Severity, int] = {s: i for i, s in enumerate(Severity)}


class Category(enum.StrEnum):
    """Scoring buckets. Every check belongs to exactly one."""

    TLS = "tls"
    HEADERS = "headers"
    COOKIES = "cookies"
    CORS = "cors"
    DISCLOSURE = "disclosure"
    CONTENT = "content"
    DNS = "dns"
    CONFIGURATION = "configuration"


class ScanStatus(enum.StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class Role(enum.StrEnum):
    """Project roles. Owners change things; viewers only read."""

    OWNER = "owner"
    VIEWER = "viewer"


class NotificationKind(enum.StrEnum):
    WEBHOOK = "webhook"
    EMAIL = "email"


class VerificationMethod(enum.StrEnum):
    DNS_TXT = "dns_txt"
    WELL_KNOWN_FILE = "well_known_file"
    LOCAL_DEV = "local_dev"


@dataclass(frozen=True, slots=True)
class FindingDraft:
    """A finding produced by a check, before it is persisted.

    ``evidence`` must be JSON-serialisable and must never contain secrets
    (cookie values are redacted by the checks that see them).
    """

    check_id: str
    title: str
    severity: Severity
    category: Category
    remediation: str
    url: str
    cwe: int | None = None
    owasp: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.check_id, self.url, self.title)
