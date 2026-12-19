"""A small, strict Content-Security-Policy parser and analyser (CSP Level 3 semantics)."""

from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = ["CspIssue", "analyze_csp", "parse_csp"]

_NONCE_OR_HASH = re.compile(r"^'(nonce-[A-Za-z0-9+/_=-]+|sha(256|384|512)-[A-Za-z0-9+/_=-]+)'$")
_SCRIPT_DIRECTIVES = ("script-src-elem", "script-src", "default-src")
_BROAD_SOURCES = {"*", "http:", "https:", "data:", "blob:"}


def parse_csp(header: str) -> dict[str, list[str]]:
    """Parse one serialized policy. Per the spec, the first occurrence of a directive wins."""
    directives: dict[str, list[str]] = {}
    for raw in header.split(";"):
        tokens = raw.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in directives:
            directives[name] = [t.lower() if t.startswith("'") else t for t in tokens[1:]]
    return directives


@dataclass(frozen=True, slots=True)
class CspIssue:
    key: str
    detail: str
    medium: bool  # True => medium severity, False => low


def _script_sources(directives: dict[str, list[str]]) -> tuple[str | None, list[str]]:
    for name in _SCRIPT_DIRECTIVES:
        if name in directives:
            return name, directives[name]
    return None, []


def analyze_csp(directives: dict[str, list[str]]) -> list[CspIssue]:
    issues: list[CspIssue] = []
    script_directive, script_sources = _script_sources(directives)
    if script_directive is None:
        issues.append(
            CspIssue(
                "no-script-restriction", "neither script-src nor default-src is set", medium=True
            )
        )
    else:
        has_nonce_or_hash = any(_NONCE_OR_HASH.match(s) for s in script_sources)
        strict_dynamic = "'strict-dynamic'" in script_sources
        if "'unsafe-inline'" in script_sources and not has_nonce_or_hash:
            issues.append(
                CspIssue("unsafe-inline", f"{script_directive} allows 'unsafe-inline'", medium=True)
            )
        if "'unsafe-eval'" in script_sources:
            issues.append(
                CspIssue("unsafe-eval", f"{script_directive} allows 'unsafe-eval'", medium=True)
            )
        broad = sorted(_BROAD_SOURCES.intersection(script_sources))
        if broad and not strict_dynamic:
            issues.append(
                CspIssue(
                    "broad-source", f"{script_directive} allows {' '.join(broad)}", medium=True
                )
            )
    object_src = directives.get("object-src", directives.get("default-src"))
    if object_src != ["'none'"]:
        issues.append(CspIssue("object-src", "object-src is not 'none'", medium=False))
    if "base-uri" not in directives:
        issues.append(CspIssue("base-uri", "base-uri is not restricted", medium=False))
    return issues
