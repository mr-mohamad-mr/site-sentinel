from __future__ import annotations

import asyncio

import httpx
import pytest
import respx

from site_sentinel.config import Settings
from site_sentinel.engine.http import PoliteClient, ResponseTooLargeError, TooManyRedirectsError
from site_sentinel.engine.netguard import BlockedAddressError
from tests.conftest import public_resolver


@respx.mock
async def test_every_request_carries_the_sentinel_user_agent(client: PoliteClient) -> None:
    route = respx.get("https://example.com/").respond(200, text="ok")
    response = await client.get("https://example.com/")
    assert response.status_code == 200
    assert response.text == "ok"
    assert route.calls.last.request.headers["user-agent"].startswith("SiteSentinel/")
    assert client.request_count == 1


@respx.mock
async def test_redirects_are_followed_and_recorded(client: PoliteClient) -> None:
    respx.get("http://example.com/").respond(301, headers={"Location": "https://example.com/"})
    respx.get("https://example.com/").respond(200, text="secure")
    response = await client.get("http://example.com/")
    assert response.url == "https://example.com/"
    assert response.redirect_chain == ("http://example.com/",)


@respx.mock
async def test_303_switches_method_to_get(client: PoliteClient) -> None:
    respx.head("https://example.com/a").respond(303, headers={"Location": "/b"})
    get_b = respx.get("https://example.com/b").respond(200)
    response = await client.request("HEAD", "https://example.com/a")
    assert response.status_code == 200
    assert get_b.called


@respx.mock
async def test_redirect_into_internal_network_is_blocked(client: PoliteClient) -> None:
    respx.get("https://example.com/").respond(
        302, headers={"Location": "http://169.254.169.254/latest/meta-data/"}
    )
    metadata = respx.get("http://169.254.169.254/latest/meta-data/").respond(200)
    with pytest.raises(BlockedAddressError):
        await client.get("https://example.com/")
    assert not metadata.called


@respx.mock
async def test_redirect_loops_are_capped(settings: Settings) -> None:
    respx.get("https://example.com/loop").respond(302, headers={"Location": "/loop"})
    capped = settings.model_copy(update={"max_redirects": 2})
    async with PoliteClient(capped, resolver=public_resolver) as client:
        with pytest.raises(TooManyRedirectsError):
            await client.get("https://example.com/loop")
        assert client.request_count == 3


@respx.mock
async def test_declared_oversized_body_is_refused(settings: Settings) -> None:
    respx.get("https://example.com/big").respond(
        200, headers={"Content-Length": "999999999"}, content=b"x"
    )
    async with PoliteClient(settings, resolver=public_resolver) as client:
        with pytest.raises(ResponseTooLargeError, match="declares"):
            await client.get("https://example.com/big")


async def test_streamed_oversized_body_is_cut_off(settings: Settings) -> None:
    small = settings.model_copy(update={"max_response_bytes": 1000})

    async def chunks() -> object:
        for _ in range(10):
            yield b"a" * 500

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=chunks())  # type: ignore[arg-type]

    transport = httpx.MockTransport(handler)
    async with PoliteClient(small, transport=transport, resolver=public_resolver) as client:
        with pytest.raises(ResponseTooLargeError, match="exceeded"):
            await client.get("https://example.com/stream")


async def test_non_http_schemes_are_refused(client: PoliteClient) -> None:
    with pytest.raises(ValueError, match="non-http"):
        await client.get("file:///etc/passwd")


async def test_concurrency_never_exceeds_the_per_target_cap(settings: Settings) -> None:
    capped = settings.model_copy(update={"max_concurrency_per_target": 2})
    in_flight = 0
    peak = 0

    async def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    async with PoliteClient(capped, transport=transport, resolver=public_resolver) as client:
        await asyncio.gather(*(client.get(f"https://example.com/{i}") for i in range(8)))
    assert peak == 2


@respx.mock
async def test_charset_from_content_type_is_honoured(client: PoliteClient) -> None:
    respx.get("https://example.com/").respond(
        200,
        content="café".encode("latin-1"),
        headers={"Content-Type": 'text/html; charset="iso-8859-1"'},
    )
    response = await client.get("https://example.com/")
    assert response.text == "café"
