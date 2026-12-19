"""Check registry: plugins register themselves with ``@registry.register``."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import TypeVar

from site_sentinel.checks.base import Check
from site_sentinel.domain import Category

__all__ = ["CheckRegistry", "DuplicateCheckError", "UnknownCheckError", "default_registry"]

C = TypeVar("C", bound=type[Check])

_ID_RE = re.compile(r"^[a-z]+\.[a-z0-9_]+$")


class DuplicateCheckError(ValueError):
    pass


class UnknownCheckError(KeyError):
    pass


class CheckRegistry:
    def __init__(self) -> None:
        self._checks: dict[str, Check] = {}

    def register(self, cls: C) -> C:
        check_id = getattr(cls, "id", None)
        if not isinstance(check_id, str) or not _ID_RE.match(check_id):
            raise ValueError(f"{cls.__name__} must declare an id like 'headers.csp'")
        if not check_id.startswith(f"{cls.category.value}."):
            raise ValueError(
                f"{check_id} must be prefixed with its category {cls.category.value!r}"
            )
        if check_id in self._checks:
            raise DuplicateCheckError(check_id)
        self._checks[check_id] = cls()
        return cls

    def get(self, check_id: str) -> Check:
        try:
            return self._checks[check_id]
        except KeyError:
            raise UnknownCheckError(check_id) from None

    def all(self) -> list[Check]:
        return [self._checks[k] for k in sorted(self._checks)]

    def by_category(self, category: Category) -> list[Check]:
        return [c for c in self.all() if c.category is category]

    def select(self, ids: Iterable[str] | None) -> list[Check]:
        if ids is None:
            return self.all()
        return [self.get(i) for i in sorted(set(ids))]

    def __len__(self) -> int:
        return len(self._checks)

    def __contains__(self, check_id: object) -> bool:
        return check_id in self._checks


default_registry = CheckRegistry()
