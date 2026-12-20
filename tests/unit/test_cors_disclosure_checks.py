from __future__ import annotations

import json
from collections.abc import Callable

import httpx
import pytest
import respx

from site_sentinel.checks.cors import ATTACKER_ORIGIN, CorsPolicyCheck, probe_origins
from site_sentinel.checks.disclosure import (
    BannerCheck,
    DirectoryListingCheck,
    ExposedFilesCheck,
    SourceMapCheck,
    StackTraceCheck,
    find_stack_trace,
)
from site_sentinel.domain import Severity
from site_sentinel.engine.context import ScanContext

MakeCtx = Callable[..., ScanContext]
HTML = {"Content-Type": "text/html"}


def _cors_server(policy: Callable[[str], dict[str, str]]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        origin = request.headers.get("origin", "")
        return httpx.Response(200, headers=policy(origin), text="ok")

    respx.get(host="example.com", path="/").mock(side_effect=handler)


@respx.mock
async def test_cors_reflecting_any_origin_with_credentials_is_high(make_ctx: MakeCtx) -> None:
    _cors_server(
        lambda origin: {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Credentials": "true",
        }
    )
    findings = await CorsPolicyCheck().run(make_ctx())
    by_probe = {f.evidence["probe"]: f for f in findings}
    assert set(by_probe) == {"arbitrary", "null", "suffix", "prefix", "insecure"}
    assert by_probe["arbitrary"].severity is Severity.HIGH
    assert by_probe["null"].severity is Severity.MEDIUM
    assert by_probe["insecure"].severity is Severity.MEDIUM
    assert all(f.cwe == 942 for f in findings)
    # Every probe stayed on the target: attacker origins are only *sent*, never contacted.
    assert {c.request.url.host for c in respx.calls} == {"example.com"}


@respx.mock
async def test_cors_reflection_without_credentials_is_low(make_ctx: MakeCtx) -> None:
    _cors_server(lambda origin: {"Access-Control-Allow-Origin": origin} if origin else {})
    findings = await CorsPolicyCheck().run(make_ctx(base_url="http://example.com"))
    assert {f.severity for f in findings} == {Severity.LOW}
    assert "insecure" not in {f.evidence["probe"] for f in findings}  # http target


@respx.mock
async def test_cors_wildcard_is_informational_and_allowlist_is_clean(make_ctx: MakeCtx) -> None:
    _cors_server(
        lambda _o: {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}
    )
    findings = await CorsPolicyCheck().run(make_ctx())
    assert [f.severity for f in findings] == [Severity.INFO]
    assert findings[0].evidence["access-control-allow-credentials"] is True

    respx.reset()
    _cors_server(lambda _o: {"Access-Control-Allow-Origin": "https://app.example.com"})
    assert await CorsPolicyCheck().run(make_ctx()) == []


def test_probe_origins_cover_regex_bypass_classes() -> None:
    origins = {p.key: p.origin for p in probe_origins("example.com", https=True)}
    assert origins["arbitrary"] == ATTACKER_ORIGIN
    assert origins["suffix"] == "https://example.com.sitesentinel-cors-probe.invalid"
    assert origins["prefix"] == "https://sitesentinelexample.com"
    assert origins["insecure"] == "http://example.com"


@respx.mock
async def test_banners(make_ctx: MakeCtx) -> None:
    respx.get("https://example.com/").respond(
        200, headers={"Server": "nginx/1.18.0", "X-Powered-By": "PHP/7.4.3"}
    )
    (finding,) = await BannerCheck().run(make_ctx())
    assert finding.severity is Severity.LOW
    assert finding.evidence["headers"] == {"server": "nginx/1.18.0", "x-powered-by": "PHP/7.4.3"}

    respx.reset()
    respx.get("https://example.com/").respond(200, headers={"Server": "nginx"})
    assert await BannerCheck().run(make_ctx()) == []


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ('Traceback (most recent call last):\n  File "app.py"', "python"),
        ("\tat org.springframework.web.Foo.bar(Foo.java:10)", "java"),
        ("<b>Fatal error</b>:  Uncaught Error in /var/www/x.php on line <b>3</b>", "php"),
        ("You have an error in your SQL syntax; check the manual", "sql-error"),
        ("Server Error in '/' Application.", "dotnet"),
        ("    at Object.<anonymous> (/srv/app/index.js:10:5)", "node"),
        ("<h1>Welcome</h1>", None),
    ],
)
def test_stack_trace_signatures(text: str, kind: str | None) -> None:
    assert find_stack_trace(text) == kind


@respx.mock
async def test_stack_trace_on_error_page(make_ctx: MakeCtx) -> None:
    respx.get("https://example.com/robots.txt").respond(404)
    respx.get("https://example.com/").respond(200, headers=HTML, text="<p>home</p>")
    respx.get(url__regex=r"https://example\.com/sitesentinel-[0-9a-f]+").respond(
        500, headers=HTML, text="<pre>Traceback (most recent call last):\n  boom</pre>"
    )
    (finding,) = await StackTraceCheck().run(make_ctx())
    assert finding.severity is Severity.MEDIUM
    assert finding.evidence == {"signature": "python", "status": 500}


def _soft_404_everything() -> None:
    respx.route(host="example.com").respond(200, headers=HTML, text="<html>Not found</html>")


@respx.mock
async def test_exposed_files_need_a_content_signature(make_ctx: MakeCtx) -> None:
    respx.get("https://example.com/.git/HEAD").respond(200, text="ref: refs/heads/main\n")
    respx.get("https://example.com/.env").respond(
        200, text="APP_KEY=base64:supersecretvalue\nDB_PASSWORD=hunter2hunter2\n"
    )
    respx.get("https://example.com/backup.zip").respond(200, content=b"PK\x03\x04" + b"\0" * 10)
    _soft_404_everything()
    findings = await ExposedFilesCheck().run(make_ctx())
    by_path = {f.evidence["path"]: f for f in findings}
    assert set(by_path) == {"/.git/HEAD", "/.env", "/backup.zip"}
    env = by_path["/.env"]
    assert env.severity is Severity.CRITICAL
    assert env.evidence["variable_names"] == ["APP_KEY", "DB_PASSWORD"]
    # Secrets are never copied into the finding.
    assert "hunter2" not in json.dumps([f.evidence for f in findings])
    assert by_path["/.git/HEAD"].severity is Severity.HIGH


@respx.mock
async def test_soft_404_sites_produce_no_exposure_findings(make_ctx: MakeCtx) -> None:
    _soft_404_everything()
    assert await ExposedFilesCheck().run(make_ctx()) == []


@respx.mock
async def test_exposure_probe_reads_only_the_first_bytes(make_ctx: MakeCtx) -> None:
    huge = b"-- MySQL dump 10.13\nCREATE TABLE users (id int);\n" + b"x" * 3_000_000
    respx.get("https://example.com/backup.sql").respond(200, content=huge)
    respx.get("https://example.com/dump.sql").mock(side_effect=httpx.ConnectError("refused"))
    respx.route(host="example.com").respond(404)
    (finding,) = await ExposedFilesCheck().run(make_ctx())
    assert finding.evidence["path"] == "/backup.sql"
    assert finding.evidence["bytes_read"] <= 65_536


@respx.mock
async def test_directory_listing(make_ctx: MakeCtx) -> None:
    respx.get("https://example.com/robots.txt").respond(404)
    respx.get("https://example.com/").respond(200, headers=HTML, text="<p>home</p>")
    respx.get("https://example.com/uploads/").respond(
        200, headers=HTML, text="<html><title>Index of /uploads</title></html>"
    )
    respx.route(host="example.com").respond(404)
    (finding,) = await DirectoryListingCheck().run(make_ctx())
    assert finding.url == "https://example.com/uploads/"
    assert finding.cwe == 548


@respx.mock
async def test_source_maps(make_ctx: MakeCtx) -> None:
    respx.get("https://example.com/robots.txt").respond(404)
    respx.get("https://example.com/").respond(
        200,
        headers=HTML,
        text=(
            '<script src="/static/app.js"></script><script src="/static/vendor.js"></script>'
            '<script src="/static/other.js"></script><script src="https://cdn.example/x.js">'
            "</script>"
        ),
    )
    respx.get("https://example.com/static/app.js").respond(
        200, text="console.log(1);\n//# sourceMappingURL=app.js.map\n"
    )
    respx.get("https://example.com/static/app.js.map").respond(
        200,
        json={"version": 3, "sources": ["src/a.ts"], "sourcesContent": ["x"], "mappings": "A"},
    )
    respx.get("https://example.com/static/vendor.js").respond(
        200, headers={"SourceMap": "https://cdn.example/vendor.js.map"}, text="v"
    )
    respx.get("https://example.com/static/other.js").respond(
        200, text="//# sourceMappingURL=data:application/json;base64,e30=\n"
    )
    findings = await SourceMapCheck().run(make_ctx())
    assert len(findings) == 1
    assert findings[0].severity is Severity.MEDIUM
    assert findings[0].evidence == {
        "script": "https://example.com/static/app.js",
        "sources": 1,
        "embeds_source_code": True,
    }
    assert not any(c.request.url.host == "cdn.example" for c in respx.calls)


@respx.mock
async def test_large_source_map_is_recognised_from_a_partial_read(make_ctx: MakeCtx) -> None:
    respx.get("https://example.com/robots.txt").respond(404)
    respx.get("https://example.com/").respond(
        200, headers=HTML, text='<script src="/app.js"></script>'
    )
    respx.get("https://example.com/app.js").respond(200, text="//# sourceMappingURL=app.js.map")
    big_map = b'{"version":3,"sources":["a.ts"],"mappings":"' + b"A" * 200_000 + b'"}'
    respx.get("https://example.com/app.js.map").respond(200, content=big_map)
    (finding,) = await SourceMapCheck().run(make_ctx())
    assert finding.severity is Severity.LOW
