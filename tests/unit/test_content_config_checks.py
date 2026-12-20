from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta

import httpx
import pytest
import respx

from site_sentinel.checks.configuration import (
    HttpMethodsCheck,
    SecurityTxtCheck,
    parse_security_txt,
)
from site_sentinel.checks.content import (
    PROBE_HOST,
    MixedContentCheck,
    OpenRedirectCheck,
    SubresourceIntegrityCheck,
)
from site_sentinel.checks.jslibs import JsLibraryCheck, clean_version, compare_versions
from site_sentinel.domain import Severity
from site_sentinel.engine.context import ScanContext
from tests.conftest import FIXED_NOW

MakeCtx = Callable[..., ScanContext]
HTML = {"Content-Type": "text/html"}


def _site(home: str, base: str = "https://example.com") -> None:
    respx.get(f"{base}/robots.txt").respond(404)
    respx.get(f"{base}/").respond(200, headers=HTML, text=home)


@respx.mock
async def test_mixed_content_active_and_passive(make_ctx: MakeCtx) -> None:
    _site(
        '<script src="http://cdn.example/a.js"></script><img src="http://img.example/x.png">'
        '<a href="http://example.org/">links are fine</a><img src="/local.png">'
    )
    findings = await MixedContentCheck().run(make_ctx())
    by_severity = {f.severity: f for f in findings}
    assert set(by_severity) == {Severity.MEDIUM, Severity.LOW}
    assert by_severity[Severity.MEDIUM].evidence["resources"] == ["script: http://cdn.example/a.js"]
    assert by_severity[Severity.LOW].evidence["count"] == 1


async def test_mixed_content_does_not_apply_to_http_sites(make_ctx: MakeCtx) -> None:
    assert await MixedContentCheck().run(make_ctx(base_url="http://example.com")) == []


@respx.mock
async def test_sri_only_flags_third_party_without_integrity(make_ctx: MakeCtx) -> None:
    _site(
        '<script src="https://cdn.example/lib.js"></script>'
        '<script src="https://cdn.example/ok.js" integrity="sha384-abc"></script>'
        '<script src="/self.js"></script>'
        '<link rel="stylesheet" href="https://fonts.example/f.css">'
        '<script src="data:text/javascript,1"></script>'
    )
    findings = await SubresourceIntegrityCheck().run(make_ctx())
    scripts = next(f for f in findings if "scripts" in f.evidence)
    styles = next(f for f in findings if "stylesheets" in f.evidence)
    assert scripts.severity is Severity.MEDIUM
    assert scripts.evidence["scripts"] == ["https://cdn.example/lib.js"]
    assert styles.severity is Severity.LOW
    assert scripts.owasp == "A08:2021"


@respx.mock
async def test_open_redirect_detected_without_contacting_the_probe_host(
    make_ctx: MakeCtx,
) -> None:
    _site('<a href="/login?next=/account&lang=en">in</a><a href="/out?callback=/x">x</a>')

    def vulnerable(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": request.url.params["next"]})

    respx.get("https://example.com/login").mock(side_effect=vulnerable)
    respx.get("https://example.com/out").respond(302, headers={"Location": "/safe"})
    (finding,) = await OpenRedirectCheck().run(make_ctx())
    assert finding.severity is Severity.LOW
    assert finding.evidence["parameter"] == "next"
    assert finding.evidence["mechanism"] == "Location header"
    assert all(c.request.url.host == "example.com" for c in respx.calls)
    assert not any(c.request.url.host == PROBE_HOST for c in respx.calls)


@respx.mock
async def test_open_redirect_via_meta_refresh_on_oauth_param(make_ctx: MakeCtx) -> None:
    _site('<a href="/sso?redirect_uri=/home">sso</a>')

    def meta(request: httpx.Request) -> httpx.Response:
        target = request.url.params["redirect_uri"]
        return httpx.Response(
            200, headers=HTML, text=f'<meta http-equiv="refresh" content="0;url={target}">'
        )

    respx.get("https://example.com/sso").mock(side_effect=meta)
    (finding,) = await OpenRedirectCheck().run(make_ctx())
    assert finding.severity is Severity.MEDIUM
    assert finding.evidence["mechanism"] == "meta refresh"


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("1.12.4", "1.12.4", 0),
        ("1.9.0", "1.10.0", -1),
        ("3.5.0", "3.4.1", 1),
        ("1.9.0b1", "1.9.0", -1),
        ("1.0.0-beta", "1.0.0", -1),
        ("1.0.1", "1.0.beta", 1),
        ("2.0.0-rc.2", "2.0.0-rc.10", -1),
        ("1.0", "1.0.0", -1),
    ],
)
def test_compare_versions(a: str, b: str, expected: int) -> None:
    assert compare_versions(a, b) == expected


def test_clean_version() -> None:
    assert clean_version("1.12.4.min") == "1.12.4"
    assert clean_version("2.1.4-slim.min") == "2.1.4"
    assert clean_version("1.0.0-beta.2") == "1.0.0-beta.2"


@respx.mock
async def test_outdated_jquery_found_by_url_and_content(make_ctx: MakeCtx) -> None:
    _site(
        '<script src="https://code.example/jquery-1.12.4.min.js"></script>'
        '<script src="/js/bundle.js"></script><script src="/js/modern.js"></script>'
    )
    respx.get("https://example.com/js/bundle.js").respond(
        200, text="/** @license AngularJS v1.5.8\n (c) 2010-2016 Google, Inc. */"
    )
    respx.get("https://example.com/js/modern.js").respond(
        200, text="/*! jQuery v3.7.1 | (c) OpenJS Foundation */"
    )
    findings = await JsLibraryCheck().run(make_ctx())
    libraries = {f.evidence["library"]: f for f in findings}
    assert set(libraries) == {"jquery", "angularjs"}  # jQuery 3.7.1 has no known issues
    jquery = libraries["jquery"]
    assert jquery.evidence["version"] == "1.12.4"
    assert {"CVE-2015-9251", "CVE-2019-11358", "CVE-2020-11022"} <= set(
        jquery.evidence["identifiers"]
    )
    assert jquery.evidence["detected_by"] == "filename"
    assert jquery.severity >= Severity.MEDIUM
    assert jquery.evidence["signature_source"].startswith("Retire.js@")
    assert libraries["angularjs"].evidence["detected_by"] == "filecontent"


@respx.mock
async def test_trace_and_options(make_ctx: MakeCtx) -> None:
    def trace(request: httpx.Request) -> httpx.Response:
        marker = request.headers["x-sitesentinel-trace"]
        return httpx.Response(200, text=f"TRACE / HTTP/1.1\nX-SiteSentinel-Trace: {marker}")

    respx.route(method="TRACE", url="https://example.com/").mock(side_effect=trace)
    respx.route(method="OPTIONS", url="https://example.com/").respond(
        200, headers={"Allow": "GET, HEAD, PUT, DELETE, OPTIONS"}
    )
    findings = await HttpMethodsCheck().run(make_ctx())
    assert [f.severity for f in findings] == [Severity.LOW, Severity.INFO]
    assert "DELETE, PUT" in findings[1].title


@respx.mock
async def test_trace_disabled_is_clean(make_ctx: MakeCtx) -> None:
    respx.route(method="TRACE", url="https://example.com/").respond(405)
    respx.route(method="OPTIONS", url="https://example.com/").respond(204, headers={"Allow": "GET"})
    assert await HttpMethodsCheck().run(make_ctx()) == []


VALID_TXT = (
    "-----BEGIN PGP SIGNED MESSAGE-----\n# comment\nContact: mailto:security@example.com\n"
    "Expires: {expires}\nPreferred-Languages: en\n"
)


@pytest.mark.parametrize(
    ("status", "content_type", "body", "expected"),
    [
        (404, "text/plain", "", "No valid security.txt"),
        (200, "text/html", "<html>soft 404</html>", "No valid security.txt"),
        (200, "text/plain", "Contact: mailto:a@example.com\n", "no valid Expires"),
        (200, "text/plain", VALID_TXT.format(expires="2020-01-01T00:00:00Z"), "has expired"),
        (200, "text/plain", VALID_TXT.format(expires="not a date"), "no valid Expires"),
        (
            200,
            "text/plain; charset=utf-8",
            VALID_TXT.format(expires=(FIXED_NOW + timedelta(days=90)).isoformat()),
            None,
        ),
    ],
)
@respx.mock
async def test_security_txt(
    make_ctx: MakeCtx, status: int, content_type: str, body: str, expected: str | None
) -> None:
    respx.get("https://example.com/.well-known/security.txt").respond(
        status, headers={"Content-Type": content_type}, text=body
    )
    findings = await SecurityTxtCheck().run(make_ctx())
    if expected is None:
        assert findings == []
    else:
        (finding,) = findings
        assert expected in finding.title


def test_parse_security_txt() -> None:
    fields = parse_security_txt(VALID_TXT.format(expires="2030-01-01T00:00:00Z"))
    assert fields["contact"] == ["mailto:security@example.com"]
    assert fields["preferred-languages"] == ["en"]
