"""Outdated JavaScript libraries, detected offline with bundled Retire.js signatures.

``data/js_signatures.json`` is a subset of the Retire.js repository (Apache-2.0); refresh it
with ``scripts/update_js_signatures.py``. No vulnerability API is called at scan time.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit

from site_sentinel.checks.base import Check
from site_sentinel.checks.registry import default_registry
from site_sentinel.domain import Category, FindingDraft, Severity
from site_sentinel.engine.crawler import same_origin
from site_sentinel.engine.html import parse_html

if TYPE_CHECKING:
    from site_sentinel.engine.context import ScanContext

__all__ = [
    "Detection",
    "JsLibraryCheck",
    "SignatureDatabase",
    "clean_version",
    "compare_versions",
    "load_signatures",
]

_VERSION_RE = r"[0-9][0-9.a-z_\-]+"
MAX_SCRIPT_DOWNLOADS = 8
_SEVERITY = {
    "none": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


_SUFFIX = re.compile(r"(?:[.\-](?:min|slim|pack|prod|production|dist|js))+$|[.\-]+$")


def clean_version(raw: str) -> str:
    """Drop build suffixes the greedy version pattern swallows (``1.12.4.min`` -> ``1.12.4``)."""
    previous = None
    value = raw
    while previous != value:
        previous, value = value, _SUFFIX.sub("", value)
    return value


def _parts(version: str) -> list[int | str]:
    out: list[int | str] = []
    for token in re.split(r"[.\-+]", version.lower()):
        if not token:
            continue
        match = re.match(r"^(\d+)(.*)$", token)
        if match:
            out.append(int(match.group(1)))
            if match.group(2):
                out.append(match.group(2))
        else:
            out.append(token)
    return out


def compare_versions(a: str, b: str) -> int:
    """Retire.js-style comparison: numeric parts numerically; ``1.0.0-beta < 1.0.0``."""
    left, right = _parts(a), _parts(b)
    for x, y in zip(left, right, strict=False):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, int):
            return 1  # 1.0.1 > 1.0.beta
        if isinstance(y, int):
            return -1
        return -1 if x < y else 1
    if len(left) == len(right):
        return 0
    longer, sign = (left, 1) if len(left) > len(right) else (right, -1)
    extra = longer[min(len(left), len(right))]
    # A trailing pre-release tag sorts *before* the release; a trailing number after it.
    return sign if isinstance(extra, int) else -sign


@dataclass(frozen=True, slots=True)
class Detection:
    library: str
    version: str
    url: str
    method: str


@dataclass(frozen=True, eq=False)  # identity hash: instances key the regex cache
class SignatureDatabase:
    ref: str
    libraries: dict[str, Any]
    token: str

    def _patterns(self, kind: str) -> list[tuple[str, re.Pattern[str]]]:
        compiled: list[tuple[str, re.Pattern[str]]] = []
        for name, entry in self.libraries.items():
            for pattern in entry["extractors"].get(kind, []):
                regex = pattern.replace(self.token, _VERSION_RE)
                compiled.append((name, re.compile(regex)))
        return compiled

    def detect_url(self, url: str) -> list[Detection]:
        path = urlsplit(url).path
        filename = path.rsplit("/", 1)[-1]
        found: list[Detection] = []
        for kind, subject in (("uri", path), ("filename", filename)):
            for name, regex in _compiled(self, kind):
                match = regex.search(subject)
                if match and match.groups():
                    found.append(Detection(name, clean_version(match.group(1)), url, kind))
        return found

    def detect_content(self, url: str, text: str) -> list[Detection]:
        head = text[:20_000]
        found: list[Detection] = []
        for name, regex in _compiled(self, "filecontent"):
            match = regex.search(head)
            if match and match.groups():
                found.append(Detection(name, clean_version(match.group(1)), url, "filecontent"))
        return found

    def vulnerabilities(self, library: str, version: str) -> list[dict[str, Any]]:
        matched: list[dict[str, Any]] = []
        for vuln in self.libraries.get(library, {}).get("vulnerabilities", []):
            below = vuln.get("below")
            at_or_above = vuln.get("atOrAbove")
            if below is not None and compare_versions(version, below) >= 0:
                continue
            if at_or_above is not None and compare_versions(version, at_or_above) < 0:
                continue
            matched.append(vuln)
        return matched


@lru_cache(maxsize=8)
def _compiled(db: SignatureDatabase, kind: str) -> list[tuple[str, re.Pattern[str]]]:
    return db._patterns(kind)  # noqa: SLF001 - cached per database


@lru_cache(maxsize=1)
def load_signatures() -> SignatureDatabase:
    raw = resources.files("site_sentinel.data").joinpath("js_signatures.json").read_text("utf-8")
    data = json.loads(raw)
    return SignatureDatabase(
        ref=data["ref"], libraries=data["libraries"], token=data["version_token"]
    )


def _identifiers(vulns: list[dict[str, Any]]) -> list[str]:
    ids: list[str] = []
    for vuln in vulns:
        ids.extend(vuln.get("cve", []))
        if not vuln.get("cve") and vuln.get("ghsa"):
            ids.append(vuln["ghsa"])
    return sorted(set(ids))


@default_registry.register
class JsLibraryCheck(Check):
    id = "content.js_libraries"
    name = "Outdated JavaScript libraries"
    category = Category.CONTENT
    description = "Scripts do not use library versions with known vulnerabilities (offline data)."

    def __init__(self, database: SignatureDatabase | None = None) -> None:
        self._db = database

    @property
    def db(self) -> SignatureDatabase:
        return self._db or load_signatures()

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        db = self.db
        detections: dict[tuple[str, str], Detection] = {}
        downloads = 0
        for page in await ctx.pages():
            for script in parse_html(page.text).scripts:
                url = urljoin(page.url, script.url)
                found = db.detect_url(url)
                if (
                    not found
                    and same_origin(url, ctx.base_url)
                    and downloads < MAX_SCRIPT_DOWNLOADS
                ):
                    downloads += 1
                    try:
                        body = await ctx.probe(urlsplit(url).path or "/")
                    except Exception:  # noqa: BLE001, S112 - unreachable script: nothing to say
                        continue
                    found = db.detect_content(url, body.text)
                for detection in found:
                    detections.setdefault((detection.library, detection.version), detection)
        findings: list[FindingDraft] = []
        for (library, version), detection in sorted(detections.items()):
            vulns = db.vulnerabilities(library, version)
            if not vulns:
                continue
            worst = max(_SEVERITY.get(v.get("severity", "medium"), Severity.MEDIUM) for v in vulns)
            cwes = sorted({c for v in vulns for c in v.get("cwe", [])})
            first_cwe = next((int(c.split("-")[1]) for c in cwes if c.startswith("CWE-")), 1104)
            findings.append(
                self.finding(
                    title=f"{library} {version} has {len(vulns)} known vulnerabilit"
                    f"{'y' if len(vulns) == 1 else 'ies'}",
                    severity=worst,
                    url=detection.url,
                    cwe=first_cwe,
                    owasp="A06:2021",
                    remediation=(
                        f"Upgrade {library} to the latest release and re-test the pages using it."
                    ),
                    evidence={
                        "library": library,
                        "version": version,
                        "detected_by": detection.method,
                        "identifiers": _identifiers(vulns)[:20],
                        "summaries": sorted({v["summary"] for v in vulns if v.get("summary")})[:10],
                        "signature_source": f"Retire.js@{db.ref[:12]}",
                    },
                )
            )
        return findings
