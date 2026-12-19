from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from datetime import timedelta

import pytest
import respx

from site_sentinel.checks.cookies import CookieAttributesCheck, parse_set_cookie
from site_sentinel.checks.tls import CertificateCheck, HstsCheck, HttpsCheck, ProtocolVersionCheck
from site_sentinel.domain import FindingDraft, Severity
from site_sentinel.engine.context import ScanContext
from site_sentinel.engine.tls import TlsInfo
from tests.conftest import FIXED_NOW, FakeTlsProbe

MakeCtx = Callable[..., ScanContext]


def test_parse_set_cookie() -> None:
    cookie = parse_set_cookie("SID=abc; Path=/; Secure; HttpOnly; SameSite=Strict")
    assert cookie is not None
    assert cookie.name == "SID"
    assert cookie.secure
    assert cookie.http_only
    assert cookie.same_site == "strict"
    assert cookie.session_like
    assert parse_set_cookie("garbage-without-equals") is None
    assert parse_set_cookie("=nameless") is None


async def _cookie_findings(
    make_ctx: MakeCtx, *set_cookies: str, scheme: str = "https"
) -> list[FindingDraft]:
    respx.get(f"{scheme}://example.com/").respond(
        200, headers=[("Set-Cookie", c) for c in set_cookies]
    )
    return list(await CookieAttributesCheck().run(make_ctx(f"{scheme}://example.com")))


@respx.mock
async def test_hardened_cookie_has_no_findings(make_ctx: MakeCtx) -> None:
    assert (
        await _cookie_findings(make_ctx, "__Host-session=v; Path=/; Secure; HttpOnly; SameSite=Lax")
        == []
    )


@respx.mock
async def test_weak_session_cookie(make_ctx: MakeCtx) -> None:
    findings = await _cookie_findings(make_ctx, "sessionid=SECRETVALUE; Path=/")
    by_cwe = {f.cwe: f.severity for f in findings}
    assert by_cwe == {614: Severity.MEDIUM, 1004: Severity.MEDIUM, 1275: Severity.LOW}
    for f in findings:
        assert "SECRETVALUE" not in repr(f.evidence), "cookie values must never be stored"


@respx.mock
async def test_non_session_cookie_is_lower_severity(make_ctx: MakeCtx) -> None:
    findings = await _cookie_findings(make_ctx, "theme=dark")
    assert sorted(f.severity for f in findings) == [Severity.INFO, Severity.LOW]


@respx.mock
async def test_samesite_none_requires_secure(make_ctx: MakeCtx) -> None:
    findings = await _cookie_findings(make_ctx, "pref=1; SameSite=None", scheme="http")
    assert [f.cwe for f in findings] == [1275]
    assert findings[0].severity is Severity.MEDIUM


@respx.mock
async def test_host_prefix_rules(make_ctx: MakeCtx) -> None:
    findings = await _cookie_findings(
        make_ctx, "__Host-id=1; Secure; HttpOnly; SameSite=Lax; Domain=example.com; Path=/"
    )
    assert [f.title for f in findings] == ["Cookie '__Host-id' violates the __Host- prefix rules"]


@respx.mock
async def test_deletion_cookies_are_ignored(make_ctx: MakeCtx) -> None:
    assert await _cookie_findings(make_ctx, "sessionid=; Max-Age=0") == []


@respx.mock
async def test_plain_http_without_redirect_is_high(make_ctx: MakeCtx) -> None:
    respx.get("http://example.com/").respond(200)
    [finding] = await HttpsCheck().run(make_ctx("http://example.com"))
    assert finding.severity is Severity.HIGH
    assert finding.cwe == 319


@respx.mock
async def test_http_that_redirects_to_https_is_fine(make_ctx: MakeCtx) -> None:
    respx.get("http://example.com/").respond(301, headers={"Location": "https://example.com/"})
    respx.get("https://example.com/").respond(200)
    assert await HttpsCheck().run(make_ctx("http://example.com")) == []


async def test_https_target_skips_https_check(make_ctx: MakeCtx) -> None:
    assert await HttpsCheck().run(make_ctx()) == []


async def test_healthy_certificate(make_ctx: MakeCtx, tls_probe: FakeTlsProbe) -> None:
    assert await CertificateCheck().run(make_ctx()) == []
    assert await ProtocolVersionCheck().run(make_ctx()) == []


@pytest.mark.parametrize(
    ("days_left", "severity"),
    [(-1, Severity.CRITICAL), (0, Severity.CRITICAL), (10, Severity.HIGH), (25, Severity.MEDIUM)],
)
async def test_certificate_expiry(
    make_ctx: MakeCtx, tls_probe: FakeTlsProbe, days_left: int, severity: Severity
) -> None:
    tls_probe.info = replace(tls_probe.info, not_after=FIXED_NOW + timedelta(days=days_left))
    [finding] = await CertificateCheck().run(make_ctx())
    assert finding.severity is severity
    assert finding.cwe == 298


async def test_untrusted_and_mismatched_certificate(
    make_ctx: MakeCtx, tls_probe: FakeTlsProbe
) -> None:
    tls_probe.info = replace(
        tls_probe.info,
        chain_trusted=False,
        chain_error="self-signed certificate",
        hostname_matches=False,
    )
    findings = await CertificateCheck().run(make_ctx())
    assert sorted(f.cwe or 0 for f in findings) == [295, 297]


async def test_unreachable_tls(make_ctx: MakeCtx, tls_probe: FakeTlsProbe) -> None:
    tls_probe.info = TlsInfo(reachable=False, error="connection refused")
    [finding] = await CertificateCheck().run(make_ctx())
    assert finding.title == "TLS handshake failed"
    assert await ProtocolVersionCheck().run(make_ctx()) == []


async def test_tls_probe_result_is_memoised(make_ctx: MakeCtx, tls_probe: FakeTlsProbe) -> None:
    ctx = make_ctx()
    await CertificateCheck().run(ctx)
    await ProtocolVersionCheck().run(ctx)
    assert tls_probe.calls == 1


async def test_legacy_and_obsolete_protocols(make_ctx: MakeCtx, tls_probe: FakeTlsProbe) -> None:
    tls_probe.info = replace(tls_probe.info, protocol="TLSv1", legacy_accepted=("TLSv1", "TLSv1.1"))
    findings = await ProtocolVersionCheck().run(make_ctx())
    assert [f.severity for f in findings] == [Severity.HIGH, Severity.MEDIUM, Severity.MEDIUM]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, [Severity.MEDIUM]),
        ("max-age=abc", [Severity.MEDIUM]),
        ("max-age=300", [Severity.LOW, Severity.INFO]),
        ("max-age=31536000", [Severity.INFO]),
        ('max-age="63072000"; includeSubDomains; preload', []),
    ],
)
@respx.mock
async def test_hsts(make_ctx: MakeCtx, value: str | None, expected: list[Severity]) -> None:
    headers = {} if value is None else {"Strict-Transport-Security": value}
    respx.get("https://example.com/").respond(200, headers=headers)
    findings = await HstsCheck().run(make_ctx())
    assert [f.severity for f in findings] == expected


@respx.mock
async def test_hsts_is_not_judged_over_plain_http(make_ctx: MakeCtx) -> None:
    respx.get("http://example.com/").respond(200)
    assert await HstsCheck().run(make_ctx("http://example.com")) == []
