"""robots.txt (RFC 9309) parsing and matching for the crawler.

Semantics implemented, per RFC 9309 and Google's specification:

* the group for our product token (``sitesentinel``) is used when present, otherwise the
  ``*`` group; a specific group does **not** inherit rules from ``*``;
* several groups naming the same agent are merged;
* the longest matching rule wins, and an ``Allow`` wins a tie with a ``Disallow``;
* ``*`` matches any sequence and a trailing ``$`` anchors the end of the path;
* ``/robots.txt`` itself is always allowed;
* fetch outcomes: 4xx means "no restrictions", 5xx or unreachable means "disallow all".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

__all__ = ["PRODUCT_TOKEN", "RobotsPolicy", "parse_robots"]

PRODUCT_TOKEN = "sitesentinel"  # noqa: S105 - robots.txt product token, not a secret
_MAX_RULES = 2000


@dataclass(frozen=True, slots=True)
class _Rule:
    allow: bool
    path: str
    regex: re.Pattern[str]

    @classmethod
    def build(cls, *, allow: bool, path: str) -> _Rule:
        anchored = path.endswith("$")
        body = path[:-1] if anchored else path
        pattern = ".*".join(re.escape(part) for part in body.split("*"))
        return cls(allow=allow, path=path, regex=re.compile(pattern + ("$" if anchored else "")))


@dataclass(frozen=True)
class RobotsPolicy:
    rules: tuple[_Rule, ...] = ()
    sitemaps: tuple[str, ...] = ()
    disallow_all: bool = False
    source: str = "none"
    _cache: dict[str, bool] = field(default_factory=dict, compare=False, repr=False)

    @classmethod
    def allow_everything(cls, source: str = "none") -> RobotsPolicy:
        return cls(source=source)

    @classmethod
    def deny_everything(cls, source: str) -> RobotsPolicy:
        return cls(disallow_all=True, source=source)

    def allowed(self, url_or_path: str) -> bool:
        parts = urlsplit(url_or_path)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        if path == "/robots.txt":
            return True
        if self.disallow_all:
            return False
        if path not in self._cache:
            self._cache[path] = self._decide(path)
        return self._cache[path]

    def _decide(self, path: str) -> bool:
        best: _Rule | None = None
        for rule in self.rules:
            if not rule.regex.match(path):
                continue
            longer = best is None or len(rule.path) > len(best.path)
            tie_allow = best is not None and len(rule.path) == len(best.path) and rule.allow
            if longer or tie_allow:
                best = rule
        return True if best is None else best.allow


def _groups(text: str) -> tuple[list[tuple[list[str], list[_Rule]]], list[str]]:
    groups: list[tuple[list[str], list[_Rule]]] = []
    sitemaps: list[str] = []
    agents: list[str] = []
    rules: list[_Rule] = []
    collecting_agents = False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip()
        if key == "user-agent":
            if not collecting_agents:
                if agents:
                    groups.append((agents, rules))
                agents, rules = [], []
            agents.append(value.lower())
            collecting_agents = True
            continue
        if key == "sitemap":
            sitemaps.append(value)
            continue
        collecting_agents = False
        # An empty Disallow means "allow everything" and matches nothing.
        is_rule = key in {"allow", "disallow"} and value.startswith(("/", "*"))
        if is_rule and agents and len(rules) < _MAX_RULES:
            rules.append(_Rule.build(allow=key == "allow", path=value))
    if agents:
        groups.append((agents, rules))
    return groups, sitemaps


def _token_matches(agent: str, token: str) -> bool:
    # A group line may carry a full UA string; compare its product token.
    product = re.split(r"[/\s]", agent, maxsplit=1)[0]
    return product == token


def parse_robots(text: str, token: str = PRODUCT_TOKEN) -> RobotsPolicy:
    groups, sitemaps = _groups(text)
    specific = [
        r
        for agents, rules in groups
        if any(_token_matches(a, token) for a in agents)
        for r in rules
    ]
    has_specific = any(any(_token_matches(a, token) for a in agents) for agents, _ in groups)
    if has_specific:
        chosen = specific
    else:
        chosen = [r for agents, rules in groups if "*" in agents for r in rules]
    return RobotsPolicy(rules=tuple(chosen), sitemaps=tuple(sitemaps), source="robots.txt")
