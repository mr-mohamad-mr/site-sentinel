"""Page content checks over the crawled pages: mixed content, SRI, open redirects."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from site_sentinel.checks.base import Check
from site_sentinel.checks.registry import default_registry
from site_sentinel.domain import Category, FindingDraft, Severity
from site_sentinel.engine.crawler import same_origin
from site_sentinel.engine.html import Resource, parse_html

if TYPE_CHECKING:
    from site_sentinel.engine.context import ScanContext

__all__ = [
    "REDIRECT_PARAMS",
    "MixedContentCheck",
    "OpenRedirectCheck",
    "SubresourceIntegrityCheck",
]

OWASP_CRYPTO = "A02:2021"
OWASP_INTEGRITY = "A08:2021"
OWASP_ACCESS_CONTROL = "A01:2021"

# Active content can rewrite the page; passive content can only be observed/replaced.
_ACTIVE = {
    ("script", "src"),
    ("iframe", "src"),
    ("frame", "src"),
    ("object", "data"),
    ("embed", "src"),
    ("form", "action"),
}


def _is_active(resource: Resource) -> bool:
    if resource.tag == "link":
        return "stylesheet" in resource.rel.split()
    return (resource.tag, resource.attr) in _ACTIVE


@default_registry.register
class MixedContentCheck(Check):
    id = "content.mixed_content"
    name = "Mixed content"
    category = Category.CONTENT
    description = "HTTPS pages load no scripts, frames, styles, forms or media over plain http://."

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        if not ctx.is_https:
            return []
        findings: list[FindingDraft] = []
        for page in await ctx.pages():
            if urlsplit(page.url).scheme != "https":
                continue
            active: list[str] = []
            passive: list[str] = []
            for resource in parse_html(page.text).resources:
                if resource.tag in {"a", "area"}:
                    continue  # navigation links are not loaded by the page
                absolute = urljoin(page.url, resource.url)
                if urlsplit(absolute).scheme != "http":
                    continue
                (active if _is_active(resource) else passive).append(f"{resource.tag}: {absolute}")
            if active:
                findings.append(
                    self._finding(page.url, active, severity=Severity.MEDIUM, kind="active")
                )
            if passive:
                findings.append(
                    self._finding(page.url, passive, severity=Severity.LOW, kind="passive")
                )
        return findings

    def _finding(
        self, url: str, items: list[str], *, severity: Severity, kind: str
    ) -> FindingDraft:
        return self.finding(
            title=f"HTTPS page loads {kind} content over http://",
            severity=severity,
            url=url,
            cwe=319,
            owasp=OWASP_CRYPTO,
            remediation=(
                "Load every subresource and post every form over https:// (or use "
                "protocol-relative/relative URLs); add CSP upgrade-insecure-requests as a backstop."
            ),
            evidence={"resources": sorted(set(items))[:20], "count": len(items)},
        )


@default_registry.register
class SubresourceIntegrityCheck(Check):
    id = "content.sri"
    name = "Subresource Integrity"
    category = Category.CONTENT
    description = "Third-party scripts and stylesheets carry an integrity= hash."

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        missing_scripts: set[str] = set()
        missing_styles: set[str] = set()
        first_page: dict[str, str] = {}
        for page in await ctx.pages():
            document = parse_html(page.text)
            for resource, bucket in (
                *((r, missing_scripts) for r in document.scripts),
                *((r, missing_styles) for r in document.stylesheets),
            ):
                absolute = urljoin(page.url, resource.url)
                if urlsplit(absolute).scheme not in {"http", "https"}:
                    continue
                if same_origin(absolute, ctx.base_url) or resource.integrity:
                    continue
                bucket.add(absolute)
                first_page.setdefault(absolute, page.url)
        findings: list[FindingDraft] = []
        for bucket, kind, severity in (
            (missing_scripts, "scripts", Severity.MEDIUM),
            (missing_styles, "stylesheets", Severity.LOW),
        ):
            if not bucket:
                continue
            ordered = sorted(bucket)
            findings.append(
                self.finding(
                    title=f"Third-party {kind} are loaded without Subresource Integrity",
                    severity=severity,
                    url=first_page[ordered[0]],
                    cwe=353,
                    owasp=OWASP_INTEGRITY,
                    remediation=(
                        'Pin versioned third-party files with integrity="sha384-..." and '
                        'crossorigin="anonymous", or self-host them.'
                    ),
                    evidence={kind: ordered[:20], "count": len(ordered)},
                )
            )
        return findings


# ------------------------------------------------------------------- open redirect

REDIRECT_PARAMS = frozenset(
    {
        "next",
        "url",
        "redirect",
        "redirect_url",
        "redirect_uri",
        "redirecturl",
        "return",
        "return_to",
        "returnto",
        "returnurl",
        "return_url",
        "continue",
        "dest",
        "destination",
        "go",
        "goto",
        "forward",
        "redir",
        "target",
        "to",
        "callback",
        "out",
        "link",
    }
)
_OAUTH_LIKE = {"redirect_uri", "callback"}
PROBE_HOST = "sitesentinel-redirect-probe.invalid"
PAYLOADS = (f"https://{PROBE_HOST}/", f"//{PROBE_HOST}/")
MAX_CANDIDATES = 5
_REDIRECTS = {301, 302, 303, 307, 308}


def _with_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    query = [
        (k, value if k == name else v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
    ]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


def _points_to_probe(location: str, base: str) -> bool:
    host = urlsplit(urljoin(base, location.strip())).hostname or ""
    return host.lower() == PROBE_HOST


@default_registry.register
class OpenRedirectCheck(Check):
    id = "content.open_redirect"
    name = "Open redirect (safe probe)"
    category = Category.CONTENT
    description = (
        "Redirect parameters found on crawled links do not send visitors to arbitrary hosts."
    )

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        candidates: list[tuple[str, str]] = []
        for page in await ctx.pages():
            for href in parse_html(page.text).links:
                absolute = urljoin(page.url, href)
                if not same_origin(absolute, ctx.base_url):
                    continue
                for name, _value in parse_qsl(urlsplit(absolute).query, keep_blank_values=True):
                    pair = (absolute, name)
                    if name.lower() in REDIRECT_PARAMS and pair not in candidates:
                        candidates.append(pair)
        findings: list[FindingDraft] = []
        for url, name in candidates[:MAX_CANDIDATES]:
            for payload in PAYLOADS:
                probe_url = _with_param(url, name, payload)
                # Never follow: the probe host is under the reserved .invalid TLD and is
                # only compared, never contacted.
                response = await ctx.client.request("GET", probe_url, follow_redirects=False)
                location = response.headers.get("location", "")
                via_header = response.status_code in _REDIRECTS and _points_to_probe(
                    location, probe_url
                )
                via_meta = PROBE_HOST in (parse_html(response.text).meta_refresh or "")
                if not (via_header or via_meta):
                    continue
                findings.append(
                    self.finding(
                        title=f"Open redirect via the '{name}' parameter",
                        severity=Severity.MEDIUM if name.lower() in _OAUTH_LIKE else Severity.LOW,
                        url=url,
                        cwe=601,
                        owasp=OWASP_ACCESS_CONTROL,
                        remediation=(
                            "Redirect only to relative paths or to an allow-list of hosts; reject "
                            "scheme-relative (//host) and absolute URLs to other hosts."
                        ),
                        evidence={
                            "parameter": name,
                            "payload": payload,
                            "status": response.status_code,
                            "mechanism": "Location header" if via_header else "meta refresh",
                        },
                    )
                )
                break
        return findings
