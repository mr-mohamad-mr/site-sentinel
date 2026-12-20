"""Per-scan context shared by all checks: target, client, DNS, and memoised fetches."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TypeVar
from urllib.parse import urlsplit

from site_sentinel.config import Settings
from site_sentinel.engine.crawler import Crawler, CrawlResult
from site_sentinel.engine.dns import DnsResolver
from site_sentinel.engine.http import FetchedResponse, PoliteClient
from site_sentinel.engine.robots import RobotsPolicy, parse_robots
from site_sentinel.engine.tls import TlsInfo, TlsProbe

__all__ = ["ScanContext"]

T = TypeVar("T")
_CLIENT_ERROR = 400
_SERVER_ERROR = 500


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass
class ScanContext:
    base_url: str
    client: PoliteClient
    settings: Settings
    tls_probe: TlsProbe
    dns: DnsResolver
    clock: Callable[[], datetime] = _utcnow
    _responses: dict[tuple[str, bool], FetchedResponse] = field(default_factory=dict, repr=False)
    _locks: dict[object, asyncio.Lock] = field(default_factory=dict, repr=False)
    _memo: dict[str, object] = field(default_factory=dict, repr=False)

    @property
    def hostname(self) -> str:
        return urlsplit(self.base_url).hostname or ""

    @property
    def is_https(self) -> bool:
        return urlsplit(self.base_url).scheme == "https"

    def url(self, path: str) -> str:
        """Absolute same-origin URL for ``path`` (which must start with ``/``)."""
        return self.base_url + path

    async def _once(self, key: str, factory: Callable[[], Awaitable[T]]) -> T:
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            if key not in self._memo:
                self._memo[key] = await factory()
            return self._memo[key]  # type: ignore[return-value]

    async def fetch(self, url: str | None = None) -> FetchedResponse:
        """GET ``url`` (default: the target root) once per scan; later callers share it."""
        return await self._get(url or self.base_url + "/", follow_redirects=True)

    async def probe(self, path: str) -> FetchedResponse:
        """Partial, non-redirecting GET of a same-origin path (exposure probes)."""
        key = (self.url(path), False)
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            if key not in self._responses:
                self._responses[key] = await self.client.request(
                    "GET",
                    key[0],
                    follow_redirects=False,
                    max_bytes=self.settings.probe_max_bytes,
                )
            return self._responses[key]

    async def _get(self, url: str, *, follow_redirects: bool) -> FetchedResponse:
        key = (url, follow_redirects)
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            if key not in self._responses:
                self._responses[key] = await self.client.request(
                    "GET", url, follow_redirects=follow_redirects
                )
            return self._responses[key]

    async def tls(self) -> TlsInfo:
        async def probe() -> TlsInfo:
            port = urlsplit(self.base_url).port or 443
            return await self.tls_probe.probe(self.hostname, port)

        return await self._once("tls", probe)

    async def robots(self) -> RobotsPolicy:
        async def load() -> RobotsPolicy:
            try:
                response = await self.fetch(self.url("/robots.txt"))
            except Exception:  # noqa: BLE001 - RFC 9309: unreachable means "disallow all"
                return RobotsPolicy.deny_everything("unreachable")
            if response.status_code >= _SERVER_ERROR:
                return RobotsPolicy.deny_everything(f"HTTP {response.status_code}")
            if response.status_code >= _CLIENT_ERROR:
                return RobotsPolicy.allow_everything(f"HTTP {response.status_code}")
            return parse_robots(response.text)

        return await self._once("robots", load)

    async def crawl(self) -> CrawlResult:
        async def run() -> CrawlResult:
            crawler = Crawler(
                self.fetch,
                self.base_url,
                robots=await self.robots(),
                max_pages=self.settings.crawl_max_pages,
                max_depth=self.settings.crawl_max_depth,
            )
            return await crawler.crawl()

        return await self._once("crawl", run)

    async def pages(self) -> list[FetchedResponse]:
        """HTML pages collected by the crawler (the landing page first)."""
        return (await self.crawl()).pages
