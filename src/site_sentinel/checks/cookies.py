"""Cookie attribute checks. Cookie *values* are never stored in evidence."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from site_sentinel.checks.base import Check
from site_sentinel.checks.registry import default_registry
from site_sentinel.domain import Category, FindingDraft, Severity

if TYPE_CHECKING:
    from site_sentinel.engine.context import ScanContext

__all__ = ["CookieAttributesCheck", "ParsedCookie", "parse_set_cookie"]

_SESSION_LIKE = re.compile(r"sess|sid|token|auth|jwt|login|remember|csrf|xsrf", re.IGNORECASE)
OWASP_AUTH = "A07:2021"


@dataclass(frozen=True, slots=True)
class ParsedCookie:
    name: str
    attributes: dict[str, str]

    @property
    def secure(self) -> bool:
        return "secure" in self.attributes

    @property
    def http_only(self) -> bool:
        return "httponly" in self.attributes

    @property
    def same_site(self) -> str | None:
        value = self.attributes.get("samesite")
        return value.lower() if value is not None else None

    @property
    def session_like(self) -> bool:
        return bool(_SESSION_LIKE.search(self.name)) or self.name.startswith(
            ("__Host-", "__Secure-")
        )

    @property
    def is_deletion(self) -> bool:
        return self.attributes.get("max-age", "").strip() in {"0", "-1"}


def parse_set_cookie(header: str) -> ParsedCookie | None:
    """Parse a single Set-Cookie value (RFC 6265 section 5.2, lenient on attributes)."""
    pair, *attrs = header.split(";")
    name, sep, _value = pair.partition("=")
    name = name.strip()
    if not sep or not name:
        return None
    attributes: dict[str, str] = {}
    for attr in attrs:
        key, _, val = attr.strip().partition("=")
        if key:
            attributes[key.strip().lower()] = val.strip()
    return ParsedCookie(name=name, attributes=attributes)


@default_registry.register
class CookieAttributesCheck(Check):
    id = "cookies.attributes"
    name = "Cookie security attributes"
    category = Category.COOKIES

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        response = await ctx.fetch()
        https = response.url.startswith("https://")
        findings: list[FindingDraft] = []
        for raw in response.headers.get_list("set-cookie"):
            cookie = parse_set_cookie(raw)
            if cookie is None or cookie.is_deletion:
                continue
            findings.extend(self._evaluate(cookie, response.url, https=https))
        return findings

    def _evaluate(self, cookie: ParsedCookie, url: str, *, https: bool) -> list[FindingDraft]:
        evidence: dict[str, object] = {
            "cookie": cookie.name,
            "attributes": sorted(cookie.attributes),
            "samesite": cookie.same_site,
        }
        sensitive = cookie.session_like
        out: list[FindingDraft] = []
        if https and not cookie.secure:
            out.append(
                self.finding(
                    title=f"Cookie '{cookie.name}' is missing the Secure flag",
                    severity=Severity.MEDIUM if sensitive else Severity.LOW,
                    url=url,
                    cwe=614,
                    owasp=OWASP_AUTH,
                    evidence=evidence,
                    remediation="Add the Secure attribute so the cookie is never sent over HTTP.",
                )
            )
        if not cookie.http_only and sensitive:
            out.append(
                self.finding(
                    title=f"Session-like cookie '{cookie.name}' is readable by JavaScript",
                    severity=Severity.MEDIUM,
                    url=url,
                    cwe=1004,
                    owasp=OWASP_AUTH,
                    evidence=evidence,
                    remediation="Add HttpOnly unless client-side script genuinely needs the value.",
                )
            )
        if cookie.same_site is None:
            out.append(
                self.finding(
                    title=f"Cookie '{cookie.name}' has no explicit SameSite attribute",
                    severity=Severity.LOW if sensitive else Severity.INFO,
                    url=url,
                    cwe=1275,
                    owasp=OWASP_AUTH,
                    evidence=evidence,
                    remediation="Set SameSite=Lax (or Strict) explicitly; browser defaults vary.",
                )
            )
        elif cookie.same_site == "none" and not cookie.secure:
            out.append(
                self.finding(
                    title=f"Cookie '{cookie.name}' uses SameSite=None without Secure",
                    severity=Severity.MEDIUM,
                    url=url,
                    cwe=1275,
                    owasp=OWASP_AUTH,
                    evidence=evidence,
                    remediation="SameSite=None requires Secure; browsers reject it otherwise.",
                )
            )
        if cookie.name.startswith("__Host-") and (
            not cookie.secure
            or "domain" in cookie.attributes
            or cookie.attributes.get("path") != "/"
        ):
            out.append(
                self.finding(
                    title=f"Cookie '{cookie.name}' violates the __Host- prefix rules",
                    severity=Severity.LOW,
                    url=url,
                    cwe=1275,
                    owasp=OWASP_AUTH,
                    evidence=evidence,
                    remediation="__Host- cookies need Secure, Path=/ and no Domain attribute.",
                )
            )
        return out
