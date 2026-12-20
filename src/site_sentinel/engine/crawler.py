"""A bounded, same-origin, robots-respecting crawler that feeds the passive checks.

It only issues GET requests for links a visitor could click, skips links that look like
state-changing actions (``/logout``, ``/delete`` ...), never submits forms and stops at
``crawl_max_pages`` / ``crawl_max_depth``.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urljoin, urlsplit

from site_sentinel.engine.html import parse_html
from site_sentinel.engine.http import FetchedResponse
from site_sentinel.engine.robots import RobotsPolicy

__all__ = ["CrawlResult", "Crawler", "is_html", "same_origin"]

logger = logging.getLogger(__name__)

Fetch = Callable[[str], Awaitable[FetchedResponse]]

_SKIP_EXTENSIONS = re.compile(
    r"\.(?:png|jpe?g|gif|webp|avif|svg|ico|bmp|pdf|zip|gz|tgz|rar|7z|tar|mp3|mp4|webm|mov|"
    r"avi|woff2?|ttf|otf|eot|css|js|map|json|xml|txt|csv|xlsx?|docx?|pptx?|exe|dmg|apk)$",
    re.IGNORECASE,
)
# Never follow links that look like actions, even though GET should be safe.
_UNSAFE_PATH = re.compile(
    r"/(?:log-?out|sign-?out|delete|remove|destroy|unsubscribe|cancel)(?:[/?.]|$)",
    re.IGNORECASE,
)


def is_html(response: FetchedResponse) -> bool:
    media = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    return media in {"text/html", "application/xhtml+xml"}


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    default = 443 if parts.scheme == "https" else 80
    return parts.scheme, (parts.hostname or "").lower(), parts.port or default


def same_origin(a: str, b: str) -> bool:
    return _origin(a) == _origin(b)


@dataclass
class CrawlResult:
    pages: list[FetchedResponse] = field(default_factory=list)
    skipped_by_robots: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)


class Crawler:
    def __init__(
        self,
        fetch: Fetch,
        base_url: str,
        *,
        robots: RobotsPolicy,
        max_pages: int,
        max_depth: int,
    ) -> None:
        self._fetch = fetch
        self._base = base_url
        self._robots = robots
        self._max_pages = max_pages
        self._max_depth = max_depth

    def _candidates(self, page: FetchedResponse) -> list[str]:
        found: list[str] = []
        for href in parse_html(page.text).links:
            absolute, _fragment = urldefrag(urljoin(page.url, href))
            parts = urlsplit(absolute)
            if parts.scheme not in {"http", "https"} or not same_origin(absolute, self._base):
                continue
            if _SKIP_EXTENSIONS.search(parts.path) or _UNSAFE_PATH.search(parts.path):
                continue
            found.append(absolute)
        return found

    async def _visit(self, url: str, result: CrawlResult) -> FetchedResponse | None:
        # The landing page is fetched regardless (it is what any visitor loads);
        # every further page must be allowed by robots.txt.
        if url != self._base + "/" and not self._robots.allowed(url):
            result.skipped_by_robots.append(url)
            return None
        try:
            page = await self._fetch(url)
        except Exception as exc:  # noqa: BLE001 - one bad page never stops the crawl
            result.errors[url] = f"{type(exc).__name__}: {exc}"
            return None
        if not same_origin(page.url, self._base) or not is_html(page):
            return None
        result.pages.append(page)
        return page

    async def crawl(self) -> CrawlResult:
        result = CrawlResult()
        root = self._base + "/"
        seen: set[str] = {root}
        frontier = [root]
        for depth in range(self._max_depth + 1):
            next_frontier: list[str] = []
            for url in frontier:
                if len(result.pages) >= self._max_pages:
                    return result
                page = await self._visit(url, result)
                if page is None or depth == self._max_depth:
                    continue
                for link in self._candidates(page):
                    if link not in seen:  # also dedupes "/a" vs "/a#frag" on one page
                        seen.add(link)
                        next_frontier.append(link)
            frontier = next_frontier
            if not frontier:
                break
        logger.debug("crawl of %s collected %d pages", self._base, len(result.pages))
        return result
