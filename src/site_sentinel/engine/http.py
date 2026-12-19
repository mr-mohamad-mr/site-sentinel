"""PoliteClient: the only way SiteSentinel talks to a target.

Guarantees, per target host: a clear User-Agent, a token-bucket rate limit, a concurrency
cap, a timeout, a response-size cap, and an SSRF re-check on every hop (redirects are
followed manually so each Location is vetted before it is requested).
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Self
from urllib.parse import urljoin, urlsplit

import httpx

from site_sentinel.config import Settings
from site_sentinel.engine.netguard import Resolver, ensure_public_host, system_resolver
from site_sentinel.engine.ratelimit import TokenBucket

__all__ = ["FetchedResponse", "PoliteClient", "ResponseTooLargeError", "TooManyRedirectsError"]

_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


class ResponseTooLargeError(RuntimeError):
    pass


class TooManyRedirectsError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class FetchedResponse:
    """An immutable, size-capped snapshot of a response (safe to share between checks)."""

    url: str
    status_code: int
    headers: httpx.Headers
    body: bytes
    redirect_chain: tuple[str, ...] = field(default_factory=tuple)

    @property
    def text(self) -> str:
        return self.body.decode(_charset(self.headers), errors="replace")

    def header_values(self, name: str) -> list[str]:
        return self.headers.get_list(name)


def _charset(headers: httpx.Headers) -> str:
    content_type = str(headers.get("content-type", ""))
    for part in content_type.split(";"):
        key, _, value = part.strip().partition("=")
        if key.lower() == "charset" and value:
            return value.strip("\"'")
    return "utf-8"


class PoliteClient:
    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver = system_resolver,
        bucket: TokenBucket | None = None,
    ) -> None:
        self._settings = settings
        self._resolver = resolver
        self._bucket = bucket or TokenBucket(settings.requests_per_second, settings.burst)
        self._semaphore = asyncio.Semaphore(settings.max_concurrency_per_target)
        self._client = httpx.AsyncClient(
            transport=transport,
            timeout=settings.request_timeout_seconds,
            follow_redirects=False,
            headers={"User-Agent": settings.user_agent, "Accept": "*/*"},
            verify=True,
        )
        self.request_count = 0

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = True,
    ) -> FetchedResponse:
        chain: list[str] = []
        current = url
        for _hop in range(self._settings.max_redirects + 1):
            response = await self._single(method, current, headers)
            location = response.headers.get("location")
            if not (follow_redirects and response.status_code in _REDIRECT_CODES and location):
                return FetchedResponse(
                    url=response.url,
                    status_code=response.status_code,
                    headers=response.headers,
                    body=response.body,
                    redirect_chain=tuple(chain),
                )
            chain.append(current)
            current = urljoin(current, location)
            if response.status_code == 303:  # noqa: PLR2004 - RFC 9110 semantics
                method = "GET"
        raise TooManyRedirectsError(f"more than {self._settings.max_redirects} redirects")

    async def get(self, url: str, *, headers: Mapping[str, str] | None = None) -> FetchedResponse:
        return await self.request("GET", url, headers=headers)

    async def _single(
        self, method: str, url: str, headers: Mapping[str, str] | None
    ) -> FetchedResponse:
        parts = urlsplit(url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError(f"refusing non-http(s) URL: {url!r}")
        await ensure_public_host(
            parts.hostname,
            allow_private=self._settings.allow_private_targets,
            resolver=self._resolver,
        )
        async with self._semaphore:
            await self._bucket.acquire()
            self.request_count += 1
            request = self._client.build_request(method, url, headers=headers)
            response = await self._client.send(request, stream=True)
            try:
                body = await self._read_capped(response)
            finally:
                await response.aclose()
        return FetchedResponse(
            url=str(response.url),
            status_code=response.status_code,
            headers=response.headers,
            body=body,
        )

    async def _read_capped(self, response: httpx.Response) -> bytes:
        limit = self._settings.max_response_bytes
        declared = response.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > limit:
            raise ResponseTooLargeError(f"response declares {declared} bytes (limit {limit})")
        chunks: list[bytes] = []
        size = 0
        async for chunk in response.aiter_bytes():
            size += len(chunk)
            if size > limit:
                raise ResponseTooLargeError(f"response exceeded {limit} bytes")
            chunks.append(chunk)
        return b"".join(chunks)
