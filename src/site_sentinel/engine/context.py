"""Per-scan context shared by all checks: target, client, and memoised fetches."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

from site_sentinel.config import Settings
from site_sentinel.engine.http import FetchedResponse, PoliteClient
from site_sentinel.engine.tls import TlsInfo, TlsProbe

__all__ = ["ScanContext"]


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass
class ScanContext:
    base_url: str
    client: PoliteClient
    settings: Settings
    tls_probe: TlsProbe
    clock: Callable[[], datetime] = _utcnow
    _responses: dict[str, FetchedResponse] = field(default_factory=dict, repr=False)
    _locks: dict[str, asyncio.Lock] = field(default_factory=dict, repr=False)
    _tls: TlsInfo | None = field(default=None, repr=False)
    _tls_lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    @property
    def hostname(self) -> str:
        return urlsplit(self.base_url).hostname or ""

    @property
    def is_https(self) -> bool:
        return urlsplit(self.base_url).scheme == "https"

    async def fetch(self, url: str | None = None) -> FetchedResponse:
        """GET ``url`` (default: the target root) once per scan; later callers share it."""
        key = url or self.base_url + "/"
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            if key not in self._responses:
                self._responses[key] = await self.client.get(key)
            return self._responses[key]

    async def tls(self) -> TlsInfo:
        async with self._tls_lock:
            if self._tls is None:
                port = urlsplit(self.base_url).port or 443
                self._tls = await self.tls_probe.probe(self.hostname, port)
            return self._tls
