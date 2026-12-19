"""The Check plugin interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import TYPE_CHECKING, ClassVar

from site_sentinel.domain import Category, FindingDraft, Severity

if TYPE_CHECKING:
    from site_sentinel.engine.context import ScanContext

__all__ = ["Check"]


class Check(ABC):
    """A passive, side-effect-free security check.

    Subclasses declare a stable ``id`` (``<category>.<name>``), a human ``name`` and the
    scoring ``category``; ``run`` returns zero or more findings. Checks must only issue
    safe requests (GET/HEAD/OPTIONS) through ``ctx.client`` and never send payloads that
    change server state.
    """

    id: ClassVar[str]
    name: ClassVar[str]
    category: ClassVar[Category]
    description: ClassVar[str] = ""

    @abstractmethod
    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        raise NotImplementedError

    def finding(  # noqa: PLR0913 - mirrors the FindingDraft fields
        self,
        *,
        title: str,
        severity: Severity,
        remediation: str,
        url: str,
        cwe: int | None = None,
        owasp: str | None = None,
        evidence: dict[str, object] | None = None,
    ) -> FindingDraft:
        return FindingDraft(
            check_id=self.id,
            title=title,
            severity=severity,
            category=self.category,
            remediation=remediation,
            url=url,
            cwe=cwe,
            owasp=owasp,
            evidence=dict(evidence or {}),
        )
