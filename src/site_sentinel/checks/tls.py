"""Transport security checks: HTTPS use, certificate health, protocol versions and HSTS."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from typing import TYPE_CHECKING

from site_sentinel.checks.base import Check
from site_sentinel.checks.registry import default_registry
from site_sentinel.domain import Category, FindingDraft, Severity

if TYPE_CHECKING:
    from site_sentinel.engine.context import ScanContext

__all__ = ["CertificateCheck", "HstsCheck", "HttpsCheck", "ProtocolVersionCheck"]

OWASP_CRYPTO = "A02:2021"
HSTS_MIN_MAX_AGE = 15_552_000  # 180 days, the floor most guidance (and preload) accepts


@default_registry.register
class HttpsCheck(Check):
    id = "tls.https"
    name = "HTTPS in use"
    category = Category.TLS

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        if ctx.is_https:
            return []
        response = await ctx.fetch()
        if response.url.startswith("https://"):
            return []  # plain HTTP redirects to HTTPS: fine
        return [
            self.finding(
                title="Site is served over plain HTTP without redirecting to HTTPS",
                severity=Severity.HIGH,
                url=response.url,
                cwe=319,
                owasp=OWASP_CRYPTO,
                remediation="Serve the site over HTTPS and 301-redirect every HTTP request to it.",
                evidence={"final_url": response.url, "redirects": list(response.redirect_chain)},
            )
        ]


@default_registry.register
class CertificateCheck(Check):
    id = "tls.certificate"
    name = "TLS certificate"
    category = Category.TLS

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        if not ctx.is_https:
            return []
        info = await ctx.tls()
        url = ctx.base_url
        if not info.reachable:
            return [
                self.finding(
                    title="TLS handshake failed",
                    severity=Severity.HIGH,
                    url=url,
                    cwe=319,
                    owasp=OWASP_CRYPTO,
                    remediation="Make sure the server completes a TLS handshake "
                    "with modern clients (TLS 1.2+).",
                    evidence={"error": info.error},
                )
            ]
        findings: list[FindingDraft] = []
        evidence: dict[str, object] = {
            "subject_cn": info.subject_cn,
            "issuer_cn": info.issuer_cn,
            "san": list(info.san),
            "not_after": info.not_after.isoformat() if info.not_after else None,
        }
        if not info.chain_trusted:
            findings.append(
                self.finding(
                    title="Certificate is not trusted (self-signed, unknown CA or broken chain)",
                    severity=Severity.HIGH,
                    url=url,
                    cwe=295,
                    owasp=OWASP_CRYPTO,
                    remediation="Use a certificate from a public CA and serve the full chain "
                    "(leaf + intermediates).",
                    evidence={**evidence, "error": info.chain_error},
                )
            )
        if info.hostname_matches is False:
            findings.append(
                self.finding(
                    title=f"Certificate does not cover {ctx.hostname}",
                    severity=Severity.HIGH,
                    url=url,
                    cwe=297,
                    owasp=OWASP_CRYPTO,
                    remediation="Issue a certificate whose Subject Alternative Names include "
                    "this hostname.",
                    evidence=evidence,
                )
            )
        if info.not_after is not None:
            remaining = info.not_after - ctx.clock()
            if remaining <= timedelta(0):
                findings.append(
                    self.finding(
                        title="Certificate has expired",
                        severity=Severity.CRITICAL,
                        url=url,
                        cwe=298,
                        owasp=OWASP_CRYPTO,
                        remediation="Renew the certificate now and automate renewal (ACME).",
                        evidence=evidence,
                    )
                )
            elif remaining <= timedelta(days=30):
                days = remaining.days
                findings.append(
                    self.finding(
                        title=f"Certificate expires in {days} day{'s' if days != 1 else ''}",
                        severity=Severity.HIGH
                        if remaining <= timedelta(days=14)
                        else Severity.MEDIUM,
                        url=url,
                        cwe=298,
                        owasp=OWASP_CRYPTO,
                        remediation="Renew the certificate and automate renewal (ACME).",
                        evidence={**evidence, "days_left": days},
                    )
                )
        return findings


_MODERN = {"TLSv1.2", "TLSv1.3"}


@default_registry.register
class ProtocolVersionCheck(Check):
    id = "tls.protocols"
    name = "TLS protocol versions"
    category = Category.TLS

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        if not ctx.is_https:
            return []
        info = await ctx.tls()
        if not info.reachable:
            return []
        findings: list[FindingDraft] = []
        if info.protocol and info.protocol not in _MODERN:
            findings.append(
                self.finding(
                    title=f"Server negotiated an obsolete protocol ({info.protocol})",
                    severity=Severity.HIGH,
                    url=ctx.base_url,
                    cwe=327,
                    owasp=OWASP_CRYPTO,
                    remediation="Enable TLS 1.2 and TLS 1.3 and disable everything older.",
                    evidence={"negotiated": info.protocol},
                )
            )
        findings.extend(
            self.finding(
                title=f"Server still accepts {label}",
                severity=Severity.MEDIUM,
                url=ctx.base_url,
                cwe=327,
                owasp=OWASP_CRYPTO,
                remediation=f"Disable {label} (deprecated by RFC 8996).",
                evidence={"protocol": label},
            )
            for label in info.legacy_accepted
        )
        return findings


@default_registry.register
class HstsCheck(Check):
    id = "tls.hsts"
    name = "HTTP Strict Transport Security"
    category = Category.TLS

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        response = await ctx.fetch()
        if not response.url.startswith("https://"):
            return []  # HSTS is ignored over HTTP; tls.https reports the real problem
        raw = response.headers.get("strict-transport-security")
        fix = f"Send Strict-Transport-Security: max-age={HSTS_MIN_MAX_AGE * 2}; includeSubDomains"
        if raw is None:
            return [
                self.finding(
                    title="Strict-Transport-Security header is missing",
                    severity=Severity.MEDIUM,
                    url=response.url,
                    cwe=319,
                    owasp=OWASP_CRYPTO,
                    remediation=fix,
                )
            ]
        directives = _parse_hsts(raw)
        max_age = directives.get("max-age")
        if max_age is None or not max_age.isdigit():
            return [
                self.finding(
                    title="Strict-Transport-Security has no valid max-age",
                    severity=Severity.MEDIUM,
                    url=response.url,
                    cwe=319,
                    owasp=OWASP_CRYPTO,
                    remediation=fix,
                    evidence={"value": raw},
                )
            ]
        findings: list[FindingDraft] = []
        if int(max_age) < HSTS_MIN_MAX_AGE:
            findings.append(
                self.finding(
                    title=f"HSTS max-age is short ({max_age}s)",
                    severity=Severity.LOW,
                    url=response.url,
                    cwe=319,
                    owasp=OWASP_CRYPTO,
                    remediation=fix,
                    evidence={"value": raw},
                )
            )
        if "includesubdomains" not in directives:
            findings.append(
                self.finding(
                    title="HSTS does not include subdomains",
                    severity=Severity.INFO,
                    url=response.url,
                    cwe=319,
                    owasp=OWASP_CRYPTO,
                    remediation=fix,
                    evidence={"value": raw},
                )
            )
        return findings


def _parse_hsts(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in raw.split(";"):
        key, _, value = part.strip().partition("=")
        key = key.strip().lower()
        if key and key not in out:
            out[key] = value.strip().strip('"')
    return out
