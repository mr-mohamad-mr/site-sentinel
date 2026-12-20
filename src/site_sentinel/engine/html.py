"""Tolerant HTML extraction with the standard-library parser (no JS execution, no network).

Checks never regex raw HTML for structure; they read a :class:`PageDocument` instead.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser

__all__ = ["PageDocument", "Resource", "parse_html"]

# (tag, attribute) pairs whose value is a URL the browser loads or navigates to.
_URL_ATTRS: dict[str, tuple[str, ...]] = {
    "a": ("href",),
    "area": ("href",),
    "script": ("src",),
    "link": ("href",),
    "img": ("src",),
    "iframe": ("src",),
    "frame": ("src",),
    "embed": ("src",),
    "object": ("data",),
    "audio": ("src",),
    "video": ("src", "poster"),
    "source": ("src",),
    "track": ("src",),
    "form": ("action",),
    "input": ("src",),
}
_MAX_ITEMS = 2000  # bounds memory on hostile pages


@dataclass(frozen=True, slots=True)
class Resource:
    """One URL-bearing element, e.g. ``<script src=... integrity=...>``."""

    tag: str
    attr: str
    url: str
    rel: str = ""
    integrity: str | None = None
    crossorigin: str | None = None


@dataclass
class PageDocument:
    title: str = ""
    resources: list[Resource] = field(default_factory=list)
    meta_refresh: str | None = None
    inline_script_count: int = 0

    @property
    def links(self) -> list[str]:
        return [r.url for r in self.resources if r.tag in {"a", "area"}]

    @property
    def scripts(self) -> list[Resource]:
        return [r for r in self.resources if r.tag == "script"]

    @property
    def stylesheets(self) -> list[Resource]:
        return [r for r in self.resources if r.tag == "link" and "stylesheet" in r.rel.split()]


class _Extractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.doc = PageDocument()
        self._in_title = False
        self._title_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "meta" and values.get("http-equiv", "").lower() == "refresh":
            self.doc.meta_refresh = values.get("content", "")
        elif tag == "script" and "src" not in values:
            self.doc.inline_script_count += 1
        for attr in _URL_ATTRS.get(tag, ()):
            url = values.get(attr, "").strip()
            if url and len(self.doc.resources) < _MAX_ITEMS:
                self.doc.resources.append(
                    Resource(
                        tag=tag,
                        attr=attr,
                        url=url,
                        rel=values.get("rel", "").lower(),
                        integrity=values.get("integrity") or None,
                        crossorigin=values.get("crossorigin"),
                    )
                )

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)

    def close(self) -> None:
        super().close()
        self.doc.title = " ".join("".join(self._title_parts).split())


def parse_html(text: str) -> PageDocument:
    parser = _Extractor()
    parser.feed(text)
    parser.close()
    return parser.doc
