"""Security response header checks (OWASP Secure Headers Project guidance)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from site_sentinel.checks.base import Check
from site_sentinel.checks.csp import analyze_csp, parse_csp
from site_sentinel.checks.registry import default_registry
from site_sentinel.domain import Category, FindingDraft, Severity

if TYPE_CHECKING:
    from site_sentinel.engine.context import ScanContext

__all__ = [
    "ContentSecurityPolicyCheck",
    "ContentTypeOptionsCheck",
    "CrossOriginIsolationCheck",
    "FramingProtectionCheck",
    "PermissionsPolicyCheck",
    "ReferrerPolicyCheck",
]

OWASP_MISCONFIG = "A05:2021"


def _is_html(content_type: str) -> bool:
    media_type = content_type.split(";", maxsplit=1)[0].strip().lower()
    return media_type in {"text/html", "application/xhtml+xml"}


@default_registry.register
class ContentSecurityPolicyCheck(Check):
    id = "headers.csp"
    name = "Content-Security-Policy"
    category = Category.HEADERS
    description = "A CSP is present and does not allow inline/eval or broad script sources."

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        response = await ctx.fetch()
        enforced = response.headers.get_list("content-security-policy")
        report_only = response.headers.get_list("content-security-policy-report-only")
        if not enforced:
            if not _is_html(response.headers.get("content-type", "")):
                return []
            title = (
                "Content-Security-Policy is only in report-only mode"
                if report_only
                else "Content-Security-Policy header is missing"
            )
            return [
                self.finding(
                    title=title,
                    severity=Severity.MEDIUM,
                    url=response.url,
                    cwe=693,
                    owasp=OWASP_MISCONFIG,
                    remediation=(
                        "Send an enforced Content-Security-Policy. A strict starting point: "
                        "default-src 'self'; script-src 'self' 'nonce-{random}'; "
                        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'."
                    ),
                    evidence={"report_only": report_only},
                )
            ]
        # Multiple enforced policies all apply; analyse the first and report its issues.
        directives = parse_csp(enforced[0])
        return [
            self.finding(
                title=f"Weak Content-Security-Policy: {issue.detail}",
                severity=Severity.MEDIUM if issue.medium else Severity.LOW,
                url=response.url,
                cwe=693,
                owasp=OWASP_MISCONFIG,
                remediation=_CSP_FIX[issue.key],
                evidence={"policy": enforced[0], "issue": issue.key},
            )
            for issue in analyze_csp(directives)
        ]


_CSP_FIX = {
    "no-script-restriction": "Add default-src 'self' (or a nonce-based script-src).",
    "unsafe-inline": "Replace 'unsafe-inline' with per-response nonces or script hashes.",
    "unsafe-eval": "Remove 'unsafe-eval'; refactor code that uses eval()/new Function().",
    "broad-source": "Allow explicit origins, or use nonces with 'strict-dynamic'.",
    "object-src": "Add object-src 'none' to block plugin content.",
    "base-uri": "Add base-uri 'none' (or 'self') to stop <base> tag injection.",
}


@default_registry.register
class FramingProtectionCheck(Check):
    id = "headers.framing"
    name = "Clickjacking protection"
    category = Category.HEADERS
    description = "X-Frame-Options or CSP frame-ancestors restricts who may frame the page."

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        response = await ctx.fetch()
        if not _is_html(response.headers.get("content-type", "")):
            return []
        csp = response.headers.get("content-security-policy")
        frame_ancestors = parse_csp(csp).get("frame-ancestors") if csp else None
        xfo = (response.headers.get("x-frame-options") or "").strip().upper()
        if frame_ancestors is not None:
            return []
        if xfo in {"DENY", "SAMEORIGIN"}:
            return []
        remediation = (
            "Send Content-Security-Policy: frame-ancestors 'none' (or 'self') and "
            "X-Frame-Options: DENY for older browsers."
        )
        if xfo:
            return [
                self.finding(
                    title=f"X-Frame-Options has an ineffective value ({xfo})",
                    severity=Severity.LOW,
                    url=response.url,
                    cwe=1021,
                    owasp=OWASP_MISCONFIG,
                    remediation=remediation,
                    evidence={"x-frame-options": xfo},
                )
            ]
        return [
            self.finding(
                title="Page can be framed by any site (no X-Frame-Options or frame-ancestors)",
                severity=Severity.MEDIUM,
                url=response.url,
                cwe=1021,
                owasp=OWASP_MISCONFIG,
                remediation=remediation,
                evidence={
                    "note": "Screening signal: exploitability depends on a state-changing action "
                    "reachable in the framed page and on SameSite cookies.",
                },
            )
        ]


@default_registry.register
class ContentTypeOptionsCheck(Check):
    id = "headers.content_type_options"
    name = "X-Content-Type-Options"
    category = Category.HEADERS

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        response = await ctx.fetch()
        value = (response.headers.get("x-content-type-options") or "").strip().lower()
        if value == "nosniff":
            return []
        return [
            self.finding(
                title="X-Content-Type-Options: nosniff is missing",
                severity=Severity.LOW,
                url=response.url,
                cwe=693,
                owasp=OWASP_MISCONFIG,
                remediation="Send X-Content-Type-Options: nosniff on every response.",
                evidence={"value": value or None},
            )
        ]


_LEAKY_REFERRER = {"unsafe-url", "no-referrer-when-downgrade", "origin-when-cross-origin"}


@default_registry.register
class ReferrerPolicyCheck(Check):
    id = "headers.referrer_policy"
    name = "Referrer-Policy"
    category = Category.HEADERS

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        response = await ctx.fetch()
        raw = response.headers.get("referrer-policy")
        remediation = "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)."
        if raw is None:
            return [
                self.finding(
                    title="Referrer-Policy header is missing",
                    severity=Severity.INFO,
                    url=response.url,
                    cwe=200,
                    owasp=OWASP_MISCONFIG,
                    remediation=remediation,
                )
            ]
        # The last recognised token wins (fallback list semantics).
        effective = [t.strip().lower() for t in raw.split(",") if t.strip()][-1:]
        if effective and effective[0] in _LEAKY_REFERRER:
            return [
                self.finding(
                    title=f"Referrer-Policy '{effective[0]}' leaks full URLs cross-origin",
                    severity=Severity.LOW,
                    url=response.url,
                    cwe=200,
                    owasp=OWASP_MISCONFIG,
                    remediation=remediation,
                    evidence={"value": raw},
                )
            ]
        return []


@default_registry.register
class PermissionsPolicyCheck(Check):
    id = "headers.permissions_policy"
    name = "Permissions-Policy"
    category = Category.HEADERS

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        response = await ctx.fetch()
        if response.headers.get("permissions-policy") is not None:
            return []
        if not _is_html(response.headers.get("content-type", "")):
            return []
        return [
            self.finding(
                title="Permissions-Policy header is missing",
                severity=Severity.INFO,
                url=response.url,
                owasp=OWASP_MISCONFIG,
                remediation="Disable features you do not use, e.g. "
                "Permissions-Policy: camera=(), microphone=(), geolocation=().",
            )
        ]


@default_registry.register
class CrossOriginIsolationCheck(Check):
    id = "headers.cross_origin"
    name = "Cross-Origin-Opener/Embedder/Resource-Policy"
    category = Category.HEADERS

    _EXPECTED = (
        (
            "cross-origin-opener-policy",
            "same-origin",
            "Isolates your browsing context from cross-origin popups (XS-Leaks).",
        ),
        (
            "cross-origin-resource-policy",
            "same-origin",
            "Stops other origins from embedding your resources (Spectre-style leaks).",
        ),
        (
            "cross-origin-embedder-policy",
            "require-corp",
            "Needed, with COOP, for cross-origin isolation.",
        ),
    )

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        response = await ctx.fetch()
        findings: list[FindingDraft] = []
        for header, recommended, why in self._EXPECTED:
            if response.headers.get(header) is None:
                findings.append(
                    self.finding(
                        title=f"{header.title()} header is missing",
                        severity=Severity.INFO,
                        url=response.url,
                        owasp=OWASP_MISCONFIG,
                        remediation=f"Consider {header.title()}: {recommended}. {why}",
                        evidence={"header": header},
                    )
                )
        return findings
