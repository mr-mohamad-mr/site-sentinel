from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest
import respx
from hypothesis import given
from hypothesis import strategies as st

from site_sentinel.engine.context import ScanContext
from site_sentinel.engine.crawler import Crawler, same_origin
from site_sentinel.engine.html import parse_html
from site_sentinel.engine.http import PoliteClient
from site_sentinel.engine.robots import RobotsPolicy, parse_robots

MakeCtx = Callable[..., ScanContext]
HTML = {"Content-Type": "text/html; charset=utf-8"}

ROBOTS = """
# comment
User-agent: *
Disallow: /private/
Allow: /private/public-page
Disallow: /*.php$
Sitemap: https://example.com/sitemap.xml

User-agent: OtherBot
Disallow: /
"""


@pytest.mark.parametrize(
    ("path", "allowed"),
    [
        ("/", True),
        ("/private/", False),
        ("/private/secret", False),
        ("/private/public-page", True),  # longer Allow wins
        ("/index.php", False),  # '$' anchors the end
        ("/index.php?x=1", True),
        ("/robots.txt", True),
    ],
)
def test_star_group_longest_match(path: str, allowed: bool) -> None:
    policy = parse_robots(ROBOTS)
    assert policy.allowed(path) is allowed
    assert policy.sitemaps == ("https://example.com/sitemap.xml",)


def test_specific_group_does_not_inherit_from_star() -> None:
    text = "User-agent: *\nDisallow: /a\n\nUser-agent: SiteSentinel/1.0\nDisallow: /b\n"
    policy = parse_robots(text)
    assert policy.allowed("/a") is True  # the * rule does not apply to our group
    assert policy.allowed("/b") is False


def test_allow_wins_a_tie_and_grouped_agents_share_rules() -> None:
    text = "User-agent: foo\nUser-agent: *\nDisallow: /x\nAllow: /x\n"
    assert parse_robots(text).allowed("/x") is True


def test_empty_disallow_allows_everything_and_full_urls_work() -> None:
    policy = parse_robots("User-agent: *\nDisallow:\n")
    assert policy.allowed("https://example.com/anything?q=1") is True
    assert RobotsPolicy.deny_everything("HTTP 503").allowed("/x") is False
    assert RobotsPolicy.deny_everything("HTTP 503").allowed("/robots.txt") is True


@given(st.text(max_size=200))
def test_parser_and_matcher_never_crash(text: str) -> None:
    policy = parse_robots(text)
    assert isinstance(policy.allowed("/" + text[:50]), bool)


def test_parse_html_extracts_resources() -> None:
    doc = parse_html(
        """<html><head><title> Hello
        World </title><meta http-equiv="Refresh" content="0; url=/next">
        <link rel="stylesheet" href="/s.css" integrity="sha384-x">
        <script src="https://cdn.example/a.js" crossorigin="anonymous"></script>
        <script>inline()</script></head>
        <body><a href="/one">1</a><img src="http://img/x.png">
        <form action="/f"></form></body></html>"""
    )
    assert doc.title == "Hello World"
    assert doc.meta_refresh == "0; url=/next"
    assert doc.links == ["/one"]
    assert [s.url for s in doc.scripts] == ["https://cdn.example/a.js"]
    assert doc.scripts[0].crossorigin == "anonymous"
    assert doc.stylesheets[0].integrity == "sha384-x"
    assert doc.inline_script_count == 1
    assert {r.tag for r in doc.resources} >= {"img", "form", "link", "script", "a"}


def test_same_origin_normalises_default_ports() -> None:
    assert same_origin("https://example.com:443/a", "https://example.com/b")
    assert not same_origin("http://example.com/", "https://example.com/")
    assert not same_origin("https://sub.example.com/", "https://example.com/")


@respx.mock
async def test_crawler_respects_limits_robots_origin_and_unsafe_links(make_ctx: MakeCtx) -> None:
    respx.get("https://example.com/robots.txt").respond(200, text="User-agent: *\nDisallow: /no/")
    respx.get("https://example.com/").respond(
        200,
        headers=HTML,
        text=(
            '<a href="/a">a</a><a href="/no/secret">robots</a><a href="/logout">x</a>'
            '<a href="https://other.example/">off-site</a><a href="/file.pdf">pdf</a>'
            '<a href="/a#frag">dup</a><a href="mailto:x@example.com">mail</a>'
            '<a href="/data">json</a><a href="/broken">broken</a>'
        ),
    )
    respx.get("https://example.com/a").respond(200, headers=HTML, text='<a href="/deep">d</a>')
    respx.get("https://example.com/deep").respond(200, headers=HTML, text='<a href="/deeper">')
    respx.get("https://example.com/data").respond(200, json={"not": "html"})
    respx.get("https://example.com/broken").mock(side_effect=httpx.ConnectError("boom"))
    ctx = make_ctx()
    result = await ctx.crawl()
    urls = [p.url for p in result.pages]
    # depth 0, 1 and 2 (the default limit) are visited; /deeper (depth 3) is not.
    assert urls == ["https://example.com/", "https://example.com/a", "https://example.com/deep"]
    assert result.skipped_by_robots == ["https://example.com/no/secret"]
    assert "https://example.com/broken" in result.errors
    assert not any("logout" in str(c.request.url) for c in respx.calls)
    assert not any(c.request.url.host == "other.example" for c in respx.calls)
    assert await ctx.pages() is not None  # memoised: no second crawl
    assert sum(1 for c in respx.calls if c.request.url.path == "/") == 1


@respx.mock
async def test_crawler_page_cap_and_depth(make_ctx: MakeCtx, client: PoliteClient) -> None:
    links = "".join(f'<a href="/p{i}">p</a>' for i in range(10))
    respx.get(url__regex=r"https://example\.com/.*").respond(200, headers=HTML, text=links)
    crawler = Crawler(
        make_ctx().fetch,
        "https://example.com",
        robots=RobotsPolicy.allow_everything(),
        max_pages=3,
        max_depth=5,
    )
    result = await crawler.crawl()
    assert len(result.pages) == 3
    shallow = Crawler(
        client.get,
        "https://example.com",
        robots=RobotsPolicy.allow_everything(),
        max_pages=50,
        max_depth=0,
    )
    assert len((await shallow.crawl()).pages) == 1


@pytest.mark.parametrize(
    ("status", "expect_allowed"),
    [(404, True), (503, False)],
)
@respx.mock
async def test_robots_fetch_outcomes(make_ctx: MakeCtx, status: int, expect_allowed: bool) -> None:
    respx.get("https://example.com/robots.txt").respond(status)
    policy = await make_ctx().robots()
    assert policy.allowed("/anything") is expect_allowed


@respx.mock
async def test_robots_unreachable_means_disallow(make_ctx: MakeCtx) -> None:
    respx.get("https://example.com/robots.txt").mock(side_effect=httpx.ConnectError("down"))
    policy = await make_ctx().robots()
    assert policy.disallow_all
    assert policy.source == "unreachable"


@respx.mock
async def test_partial_reads_truncate_instead_of_failing(client: PoliteClient) -> None:
    respx.get("https://example.com/big").respond(200, content=b"A" * 5000)
    respx.get("https://example.com/exact").respond(200, content=b"B" * 100)
    big = await client.request("GET", "https://example.com/big", max_bytes=100)
    exact = await client.request("GET", "https://example.com/exact", max_bytes=100)
    assert big.body == b"A" * 100
    assert big.truncated is True
    assert exact.body == b"B" * 100
    assert exact.truncated is False


async def test_scan_traffic_ignores_proxy_environment(
    client: PoliteClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Found by the live smoke test: an env proxy would bypass the SSRF guard's vetting."""
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    assert client._client.trust_env is False
