"""Information disclosure: banners, stack traces, exposed files, directory listings, source maps.

Exposure probes follow the hunt-source-leak lessons: a hit needs a *content signature*,
never just ``200 OK`` (soft-404 pages return 200 for everything), and evidence never
contains the leaked bytes, only what kind of file matched (secret values are not stored).
"""

from __future__ import annotations

import asyncio
import json
import re
import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urljoin, urlsplit

from site_sentinel.checks.base import Check
from site_sentinel.checks.registry import default_registry
from site_sentinel.domain import Category, FindingDraft, Severity
from site_sentinel.engine.crawler import same_origin
from site_sentinel.engine.html import parse_html
from site_sentinel.engine.http import FetchedResponse

if TYPE_CHECKING:
    from site_sentinel.engine.context import ScanContext

__all__ = [
    "BannerCheck",
    "DirectoryListingCheck",
    "ExposedFilesCheck",
    "SourceMapCheck",
    "StackTraceCheck",
    "find_stack_trace",
]

OWASP_MISCONFIG = "A05:2021"
_OK = 200
_VERSION = re.compile(r"\d+\.\d+")

# ---------------------------------------------------------------------------- banners


_BANNER_HEADERS = (
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-runtime-version",
)


@default_registry.register
class BannerCheck(Check):
    id = "disclosure.banners"
    name = "Software version banners"
    category = Category.DISCLOSURE
    description = "Server and framework headers do not advertise exact software versions."

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        response = await ctx.fetch()
        leaked: dict[str, str] = {}
        server = response.headers.get("server", "")
        if _VERSION.search(server):
            leaked["server"] = server[:200]
        for name in _BANNER_HEADERS:
            value = response.headers.get(name)
            if value:
                leaked[name] = value[:200]
        if not leaked:
            return []
        return [
            self.finding(
                title="Response headers reveal software and versions: " + ", ".join(sorted(leaked)),
                severity=Severity.LOW,
                url=response.url,
                cwe=497,
                owasp=OWASP_MISCONFIG,
                remediation=(
                    "Remove X-Powered-By/X-AspNet-Version style headers and strip version "
                    "numbers from Server (e.g. nginx server_tokens off; Apache "
                    "ServerTokens Prod; Express app.disable('x-powered-by'))."
                ),
                evidence={"headers": leaked},
            )
        ]


# ---------------------------------------------------------------------- stack traces

_TRACE_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("python", re.compile(r"Traceback \(most recent call last\):")),
    ("django-debug", re.compile(r"You're seeing this error because you have <code>DEBUG = True")),
    ("werkzeug-debugger", re.compile(r"The debugger caught an exception in your WSGI application")),
    ("java", re.compile(r"\bat (?:java|javax|org\.springframework|org\.apache)\.[\w.$]+\(")),
    ("dotnet", re.compile(r"Server Error in '[^']*' Application|System\.\w+Exception:")),
    ("php", re.compile(r"<b>(?:Fatal error|Warning|Parse error)</b>:.{0,300} on line <b>\d+</b>")),
    ("node", re.compile(r"\bat [\w.<>]+ \((?:/|[A-Z]:\\)[^)]+\.js:\d+:\d+\)")),
    ("ruby-rails", re.compile(r"(?:ActionController::RoutingError|ActiveRecord::\w+Error)")),
    (
        "sql-error",
        re.compile(r"(?:SQLSTATE\[\w+\]|You have an error in your SQL syntax|ORA-\d{5})"),
    ),
)


def find_stack_trace(text: str) -> str | None:
    """Return the name of the first stack-trace signature found in ``text``."""
    for name, pattern in _TRACE_SIGNATURES:
        if pattern.search(text):
            return name
    return None


@default_registry.register
class StackTraceCheck(Check):
    id = "disclosure.stack_traces"
    name = "Error details and stack traces"
    category = Category.DISCLOSURE
    description = "Pages (including a 404) do not show stack traces or debug error pages."

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        pages = list(await ctx.pages())
        # A random, non-existent path shows the error page a visitor would see.
        missing = await ctx.probe(f"/sitesentinel-{secrets.token_hex(6)}")
        findings: list[FindingDraft] = []
        seen: set[str] = set()
        for page in [*pages, missing]:
            kind = find_stack_trace(page.text)
            if kind is None or kind in seen:
                continue
            seen.add(kind)
            findings.append(
                self.finding(
                    title=f"Page exposes a {kind} stack trace or debug error page",
                    severity=Severity.MEDIUM,
                    url=page.url,
                    cwe=209,
                    owasp=OWASP_MISCONFIG,
                    remediation=(
                        "Disable debug mode in production and return generic error pages; "
                        "log the details server-side instead."
                    ),
                    evidence={"signature": kind, "status": page.status_code},
                )
            )
        return findings


# --------------------------------------------------------------------- exposed files


@dataclass(frozen=True, slots=True)
class ExposureRule:
    path: str
    kind: str
    severity: Severity
    cwe: int
    matches: Callable[[bytes], bool]
    remediation: str


def _env_keys(body: bytes) -> list[str]:
    keys: list[str] = []
    for raw in body.decode("utf-8", "replace").splitlines()[:200]:
        match = re.match(r"\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=", raw)
        if match:
            keys.append(match.group(1))
    return keys


def _looks_like_env(body: bytes) -> bool:
    if body.lstrip()[:1] == b"<":
        return False
    return len(_env_keys(body)) >= 2  # noqa: PLR2004 - one KEY=VALUE line could be anything


def _contains(*needles: bytes) -> Callable[[bytes], bool]:
    return lambda body: any(n in body[:8192] for n in needles)


_GIT_RE = re.compile(rb"^(?:ref: refs/|[0-9a-f]{40}\s*$)")
_BLOCK = (
    "Block the path at the web server (deny dot-files and backups), remove the file from the "
    "document root, and rotate any secret it contained."
)

EXPOSURE_RULES: tuple[ExposureRule, ...] = (
    ExposureRule(
        "/.git/HEAD",
        "git repository",
        Severity.HIGH,
        538,
        lambda b: bool(_GIT_RE.match(b)),
        "Deploy build artefacts only, or deny /.git/ at the web server; rotate secrets in history.",
    ),
    ExposureRule(
        "/.git/config", "git config", Severity.HIGH, 538, _contains(b"[core]", b"[remote "), _BLOCK
    ),
    ExposureRule("/.env", "environment file", Severity.CRITICAL, 538, _looks_like_env, _BLOCK),
    ExposureRule(
        "/.env.local", "environment file", Severity.CRITICAL, 538, _looks_like_env, _BLOCK
    ),
    ExposureRule(
        "/.env.production", "environment file", Severity.CRITICAL, 538, _looks_like_env, _BLOCK
    ),
    ExposureRule(
        "/.svn/entries",
        "subversion metadata",
        Severity.HIGH,
        538,
        lambda b: b[:3].strip().isdigit() or b.startswith(b"<?xml"),
        _BLOCK,
    ),
    ExposureRule(
        "/.DS_Store", "macOS folder index", Severity.LOW, 538, lambda b: b[4:8] == b"Bud1", _BLOCK
    ),
    ExposureRule(
        "/.htpasswd",
        "htpasswd file",
        Severity.HIGH,
        538,
        lambda b: bool(re.match(rb"^[\w.-]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|[./\w]{13})", b)),
        _BLOCK,
    ),
    ExposureRule(
        "/backup.zip",
        "zip backup",
        Severity.HIGH,
        530,
        lambda b: b.startswith(b"PK\x03\x04"),
        _BLOCK,
    ),
    ExposureRule(
        "/backup.tar.gz",
        "tar.gz backup",
        Severity.HIGH,
        530,
        lambda b: b.startswith(b"\x1f\x8b"),
        _BLOCK,
    ),
    ExposureRule(
        "/backup.sql",
        "SQL dump",
        Severity.CRITICAL,
        530,
        _contains(b"CREATE TABLE", b"INSERT INTO", b"-- MySQL dump", b"PostgreSQL database dump"),
        _BLOCK,
    ),
    ExposureRule(
        "/dump.sql",
        "SQL dump",
        Severity.CRITICAL,
        530,
        _contains(b"CREATE TABLE", b"INSERT INTO", b"-- MySQL dump", b"PostgreSQL database dump"),
        _BLOCK,
    ),
    ExposureRule(
        "/wp-config.php.bak",
        "WordPress config backup",
        Severity.CRITICAL,
        530,
        _contains(b"DB_PASSWORD"),
        _BLOCK,
    ),
    ExposureRule(
        "/phpinfo.php",
        "phpinfo() page",
        Severity.MEDIUM,
        200,
        _contains(b"<title>phpinfo()</title>", b"PHP Version </td>"),
        "Delete diagnostic scripts such as phpinfo.php from production.",
    ),
    ExposureRule(
        "/server-status",
        "Apache server-status",
        Severity.MEDIUM,
        200,
        _contains(b"Apache Server Status for"),
        "Restrict mod_status to localhost/admin networks (Require local).",
    ),
)


@default_registry.register
class ExposedFilesCheck(Check):
    id = "disclosure.exposed_files"
    name = "Exposed sensitive files"
    category = Category.DISCLOSURE
    description = "Source control metadata, .env files, backups and diagnostics are not served."

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        responses = await asyncio.gather(
            *(ctx.probe(rule.path) for rule in EXPOSURE_RULES), return_exceptions=True
        )
        findings: list[FindingDraft] = []
        for rule, response in zip(EXPOSURE_RULES, responses, strict=True):
            if isinstance(response, BaseException):
                continue
            if response.status_code != _OK or not rule.matches(response.body):
                continue
            evidence: dict[str, object] = {
                "path": rule.path,
                "status": response.status_code,
                "bytes_read": len(response.body),
                "content_type": response.headers.get("content-type"),
            }
            if rule.kind == "environment file":
                # Key names only: values are secrets and must never be stored.
                evidence["variable_names"] = _env_keys(response.body)[:25]
            findings.append(
                self.finding(
                    title=f"Exposed {rule.kind} at {rule.path}",
                    severity=rule.severity,
                    url=response.url,
                    cwe=rule.cwe,
                    owasp=OWASP_MISCONFIG,
                    remediation=rule.remediation,
                    evidence=evidence,
                )
            )
        return findings


# ----------------------------------------------------------------- directory listing

_LISTING = re.compile(
    r"<title>\s*(?:Index of /|Directory listing for /|Directory Listing)", re.IGNORECASE
)
LISTING_PROBES = ("/uploads/", "/backup/", "/files/", "/static/", "/assets/")


@default_registry.register
class DirectoryListingCheck(Check):
    id = "disclosure.directory_listing"
    name = "Directory listing"
    category = Category.DISCLOSURE
    description = "The web server does not list directory contents."

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        candidates: list[FetchedResponse] = list(await ctx.pages())
        probes = await asyncio.gather(
            *(ctx.probe(p) for p in LISTING_PROBES), return_exceptions=True
        )
        candidates.extend(r for r in probes if isinstance(r, FetchedResponse))
        findings: list[FindingDraft] = []
        seen: set[str] = set()
        for response in candidates:
            if response.status_code != _OK or response.url in seen:
                continue
            if not _LISTING.search(response.text[:4096]):
                continue
            seen.add(response.url)
            findings.append(
                self.finding(
                    title=f"Directory listing enabled at {urlsplit(response.url).path}",
                    severity=Severity.MEDIUM,
                    url=response.url,
                    cwe=548,
                    owasp=OWASP_MISCONFIG,
                    remediation=(
                        "Disable auto-indexing (nginx autoindex off; Apache Options -Indexes) "
                        "and add index files where listings are not intended."
                    ),
                    evidence={"status": response.status_code},
                )
            )
        return findings


# ----------------------------------------------------------------------- source maps

_SOURCE_MAP_COMMENT = re.compile(rb"//[#@]\s*sourceMappingURL=([^\s'\"]+)\s*$", re.MULTILINE)
MAX_SCRIPTS = 5


def _map_reference(script: FetchedResponse) -> str | None:
    header = str(script.headers.get("sourcemap") or script.headers.get("x-sourcemap") or "")
    if header:
        return header.strip()
    matches: list[bytes] = _SOURCE_MAP_COMMENT.findall(script.body[-4096:])
    if not matches:
        return None
    reference = matches[-1].decode("utf-8", "replace")
    return None if reference.startswith("data:") else reference


def _is_source_map(body: bytes) -> tuple[bool, int, bool]:
    try:
        data = json.loads(body)
    except ValueError:
        # A large map is read partially: recognise it from its leading keys.
        head = body[:4096]
        partial = (
            head.lstrip().startswith(b"{")
            and b'"version"' in head
            and (b'"sources"' in head or b'"mappings"' in head)
        )
        return partial, 0, partial and b'"sourcesContent"' in body
    if not isinstance(data, dict) or "mappings" not in data or "sources" not in data:
        return False, 0, False
    sources = data.get("sources")
    has_content = bool(data.get("sourcesContent"))
    return True, len(sources) if isinstance(sources, list) else 0, has_content


@default_registry.register
class SourceMapCheck(Check):
    id = "disclosure.source_maps"
    name = "Public JavaScript source maps"
    category = Category.DISCLOSURE
    description = "Production bundles do not publish source maps that rebuild the source code."

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        script_urls: list[str] = []
        for page in await ctx.pages():
            for tag in parse_html(page.text).scripts:
                absolute = urljoin(page.url, tag.url)
                if same_origin(absolute, ctx.base_url) and absolute not in script_urls:
                    script_urls.append(absolute)
        findings: list[FindingDraft] = []
        for script_url in script_urls[:MAX_SCRIPTS]:
            try:
                # Full read: the sourceMappingURL comment sits at the very end of the file.
                script = await ctx.fetch(script_url)
                reference = _map_reference(script) if script.status_code == _OK else None
                if reference is None:
                    continue
                map_url = urljoin(script.url, reference)
                if not same_origin(map_url, ctx.base_url):
                    continue
                source_map = await ctx.probe(urlsplit(map_url).path or "/")
            except Exception:  # noqa: BLE001, S112 - an unreachable bundle is not a finding
                continue
            ok, source_count, has_content = _is_source_map(source_map.body)
            if source_map.status_code != _OK or not ok:
                continue
            findings.append(
                self.finding(
                    title=f"Source map published for {urlsplit(script_url).path}",
                    severity=Severity.MEDIUM if has_content else Severity.LOW,
                    url=source_map.url,
                    cwe=540,
                    owasp=OWASP_MISCONFIG,
                    remediation=(
                        "Stop publishing .map files in production (e.g. GENERATE_SOURCEMAP=false "
                        "or delete them at deploy) and purge the CDN. Redeploying alone does not "
                        "fix it: bundle hashes rotate and the new map is published again."
                    ),
                    evidence={
                        "script": script_url,
                        "sources": source_count,
                        "embeds_source_code": has_content,
                    },
                )
            )
        return findings
