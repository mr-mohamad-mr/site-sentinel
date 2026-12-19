from __future__ import annotations

from collections.abc import Callable

import pytest
import respx

from site_sentinel.checks.csp import analyze_csp, parse_csp
from site_sentinel.checks.headers import (
    ContentSecurityPolicyCheck,
    ContentTypeOptionsCheck,
    CrossOriginIsolationCheck,
    FramingProtectionCheck,
    PermissionsPolicyCheck,
    ReferrerPolicyCheck,
)
from site_sentinel.domain import Category, Severity
from site_sentinel.engine.context import ScanContext

HTML = {"Content-Type": "text/html; charset=utf-8"}
STRICT_CSP = (
    "default-src 'self'; script-src 'self' 'nonce-abc123'; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'"
)
MakeCtx = Callable[..., ScanContext]


def serve(headers: dict[str, str]) -> None:
    respx.get("https://example.com/").respond(200, headers={**HTML, **headers}, text="<html>")


def test_parse_csp_first_directive_wins_and_keywords_are_case_insensitive() -> None:
    parsed = parse_csp("Script-Src 'SELF' https://CDN.example; script-src *;;  ")
    assert parsed == {"script-src": ["'self'", "https://CDN.example"]}


def test_strict_policy_has_no_issues() -> None:
    assert analyze_csp(parse_csp(STRICT_CSP)) == []


@pytest.mark.parametrize(
    ("policy", "expected_keys"),
    [
        ("img-src 'self'", {"no-script-restriction", "object-src", "base-uri"}),
        (
            "default-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'",
            {"unsafe-inline"},
        ),
        (
            "script-src 'self' 'unsafe-inline' 'nonce-r4nd0m'; object-src 'none'; base-uri 'none'",
            set(),
        ),
        (
            "script-src 'unsafe-eval' https:; object-src 'none'; base-uri 'none'",
            {"unsafe-eval", "broad-source"},
        ),
        ("script-src 'nonce-x' 'strict-dynamic' https:; object-src 'none'; base-uri 'none'", set()),
        ("default-src *; base-uri 'none'", {"broad-source", "object-src"}),
    ],
)
def test_analyze_csp_flags_weaknesses(policy: str, expected_keys: set[str]) -> None:
    assert {i.key for i in analyze_csp(parse_csp(policy))} == expected_keys


@respx.mock
async def test_missing_csp_on_html_is_medium(make_ctx: MakeCtx) -> None:
    serve({})
    [finding] = await ContentSecurityPolicyCheck().run(make_ctx())
    assert finding.severity is Severity.MEDIUM
    assert finding.cwe == 693
    assert finding.category is Category.HEADERS
    assert "missing" in finding.title


@respx.mock
async def test_report_only_csp_is_called_out(make_ctx: MakeCtx) -> None:
    serve({"Content-Security-Policy-Report-Only": STRICT_CSP})
    [finding] = await ContentSecurityPolicyCheck().run(make_ctx())
    assert "report-only" in finding.title


@respx.mock
async def test_missing_csp_on_json_is_not_reported(make_ctx: MakeCtx) -> None:
    respx.get("https://example.com/").respond(200, json={"ok": True})
    assert await ContentSecurityPolicyCheck().run(make_ctx()) == []


@respx.mock
async def test_weak_csp_produces_one_finding_per_issue(make_ctx: MakeCtx) -> None:
    serve({"Content-Security-Policy": "default-src 'self' 'unsafe-inline' 'unsafe-eval'"})
    findings = await ContentSecurityPolicyCheck().run(make_ctx())
    issues = {f.evidence["issue"] for f in findings}
    assert issues == {"unsafe-inline", "unsafe-eval", "object-src", "base-uri"}
    assert {f.severity for f in findings} == {Severity.MEDIUM, Severity.LOW}


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({}, Severity.MEDIUM),
        ({"X-Frame-Options": "ALLOW-FROM https://a.example"}, Severity.LOW),
        ({"X-Frame-Options": "deny"}, None),
        ({"X-Frame-Options": "SAMEORIGIN"}, None),
        ({"Content-Security-Policy": "frame-ancestors 'self'"}, None),
    ],
)
@respx.mock
async def test_framing_protection(
    make_ctx: MakeCtx, headers: dict[str, str], expected: Severity | None
) -> None:
    serve(headers)
    findings = await FramingProtectionCheck().run(make_ctx())
    assert [f.severity for f in findings] == ([] if expected is None else [expected])
    for f in findings:
        assert f.cwe == 1021


@respx.mock
async def test_nosniff(make_ctx: MakeCtx) -> None:
    serve({"X-Content-Type-Options": "nosniff"})
    assert await ContentTypeOptionsCheck().run(make_ctx()) == []


@respx.mock
async def test_nosniff_missing(make_ctx: MakeCtx) -> None:
    serve({})
    [finding] = await ContentTypeOptionsCheck().run(make_ctx())
    assert finding.severity is Severity.LOW


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, Severity.INFO),
        ("unsafe-url", Severity.LOW),
        ("no-referrer, unsafe-url", Severity.LOW),
        ("unsafe-url, strict-origin-when-cross-origin", None),
        ("no-referrer", None),
    ],
)
@respx.mock
async def test_referrer_policy(
    make_ctx: MakeCtx, value: str | None, expected: Severity | None
) -> None:
    serve({} if value is None else {"Referrer-Policy": value})
    findings = await ReferrerPolicyCheck().run(make_ctx())
    assert [f.severity for f in findings] == ([] if expected is None else [expected])


@respx.mock
async def test_permissions_policy_missing_is_informational(make_ctx: MakeCtx) -> None:
    serve({})
    [finding] = await PermissionsPolicyCheck().run(make_ctx())
    assert finding.severity is Severity.INFO


@respx.mock
async def test_permissions_policy_present(make_ctx: MakeCtx) -> None:
    serve({"Permissions-Policy": "camera=()"})
    assert await PermissionsPolicyCheck().run(make_ctx()) == []


@respx.mock
async def test_cross_origin_headers(make_ctx: MakeCtx) -> None:
    serve({"Cross-Origin-Opener-Policy": "same-origin"})
    findings = await CrossOriginIsolationCheck().run(make_ctx())
    assert sorted(f.evidence["header"] for f in findings) == [
        "cross-origin-embedder-policy",
        "cross-origin-resource-policy",
    ]


@respx.mock
async def test_root_is_fetched_once_and_shared_between_checks(make_ctx: MakeCtx) -> None:
    route = respx.get("https://example.com/").respond(200, headers=HTML)
    ctx = make_ctx()
    for check in (
        ContentSecurityPolicyCheck(),
        FramingProtectionCheck(),
        ContentTypeOptionsCheck(),
    ):
        await check.run(ctx)
    assert route.call_count == 1
