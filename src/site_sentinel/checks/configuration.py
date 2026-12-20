"""Server configuration checks: HTTP methods (TRACE) and security.txt (RFC 9116)."""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from datetime import datetime
from typing import TYPE_CHECKING

from site_sentinel.checks.base import Check
from site_sentinel.checks.registry import default_registry
from site_sentinel.domain import Category, FindingDraft, Severity

if TYPE_CHECKING:
    from site_sentinel.engine.context import ScanContext

__all__ = ["HttpMethodsCheck", "SecurityTxtCheck", "parse_security_txt"]

OWASP_MISCONFIG = "A05:2021"
_OK = 200
_RISKY_ALLOWED = ("PUT", "DELETE", "PATCH", "TRACE", "TRACK", "CONNECT")


@default_registry.register
class HttpMethodsCheck(Check):
    id = "configuration.http_methods"
    name = "HTTP methods"
    category = Category.CONFIGURATION
    description = "TRACE is disabled and OPTIONS does not advertise write methods on the site root."

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        url = ctx.url("/")
        findings: list[FindingDraft] = []
        # TRACE is a safe method (RFC 9110 9.3.8): it echoes the request and changes nothing.
        marker = secrets.token_hex(8)
        trace = await ctx.client.request(
            "TRACE", url, headers={"X-SiteSentinel-Trace": marker}, follow_redirects=False
        )
        if trace.status_code == _OK and marker in trace.text:
            findings.append(
                self.finding(
                    title="HTTP TRACE is enabled and echoes request headers",
                    severity=Severity.LOW,
                    url=url,
                    cwe=693,
                    owasp=OWASP_MISCONFIG,
                    remediation=(
                        "Disable TRACE/TRACK (Apache TraceEnable off; most proxies can reject the "
                        "method) so request headers are never reflected."
                    ),
                    evidence={"status": trace.status_code, "echoed_marker": True},
                )
            )
        options = await ctx.client.request("OPTIONS", url, follow_redirects=False)
        allow = options.headers.get("allow", "")
        advertised = sorted({m.strip().upper() for m in allow.split(",")} & set(_RISKY_ALLOWED))
        if options.status_code < 400 and advertised:  # noqa: PLR2004
            findings.append(
                self.finding(
                    title="OPTIONS advertises write/debug methods: " + ", ".join(advertised),
                    severity=Severity.INFO,
                    url=url,
                    cwe=650,
                    owasp=OWASP_MISCONFIG,
                    remediation=(
                        "Only allow the methods the resource needs. Advertised methods are a "
                        "screening signal: confirm whether they are actually accepted."
                    ),
                    evidence={"allow": allow[:300]},
                )
            )
        return findings


def parse_security_txt(text: str) -> dict[str, list[str]]:
    """Field name (lower-case) -> values, ignoring comments and PGP armour lines."""
    fields: dict[str, list[str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "-----")):
            continue
        name, sep, value = line.partition(":")
        if sep and name and " " not in name:
            fields.setdefault(name.strip().lower(), []).append(value.strip())
    return fields


def _parse_expires(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


@default_registry.register
class SecurityTxtCheck(Check):
    id = "configuration.security_txt"
    name = "security.txt"
    category = Category.CONFIGURATION
    description = "/.well-known/security.txt exists with Contact and a future Expires (RFC 9116)."

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        response = await ctx.probe("/.well-known/security.txt")
        url = ctx.url("/.well-known/security.txt")
        media = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        fields = parse_security_txt(response.text) if response.status_code == _OK else {}
        remediation = (
            "Publish /.well-known/security.txt (RFC 9116) as text/plain with at least "
            "Contact: and Expires: (less than a year ahead), e.g. Contact: "
            "mailto:security@example.com"
        )
        if response.status_code != _OK or media != "text/plain" or "contact" not in fields:
            return [
                self.finding(
                    title="No valid security.txt (vulnerability disclosure contact)",
                    severity=Severity.INFO,
                    url=url,
                    remediation=remediation,
                    evidence={"status": response.status_code, "content_type": media or None},
                )
            ]
        expires_values = fields.get("expires", [])
        expires = _parse_expires(expires_values[0]) if expires_values else None
        if expires is None:
            return [
                self.finding(
                    title="security.txt has no valid Expires field",
                    severity=Severity.LOW,
                    url=url,
                    remediation=remediation,
                    evidence={"expires": expires_values[:1]},
                )
            ]
        if expires <= ctx.clock():
            return [
                self.finding(
                    title="security.txt has expired",
                    severity=Severity.LOW,
                    url=url,
                    remediation="Update the Expires field (and re-check the Contact details).",
                    evidence={"expires": expires.isoformat()},
                )
            ]
        return []
