"""Regenerate ``src/site_sentinel/data/js_signatures.json`` from the Retire.js repository.

SiteSentinel never calls a vulnerability API at scan time: it ships an offline subset of the
Retire.js signature repository (Apache-2.0). Run this script (network required) to refresh it:

    python scripts/update_js_signatures.py [--ref <git sha or branch>]

Only the ``uri``, ``filename`` and ``filecontent`` extractors are kept (``func`` needs a JS
engine and ``hashes`` need whole-file downloads), and every regex is compiled with Python's
``re`` so an incompatible pattern is dropped here rather than at scan time.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SOURCE = "https://raw.githubusercontent.com/RetireJS/retire.js/{ref}/repository/jsrepository.json"
OUT = Path(__file__).resolve().parents[1] / "src" / "site_sentinel" / "data" / "js_signatures.json"
VERSION_TOKEN = "§§version§§"  # noqa: S105 - the placeholder Retire.js uses, not a secret
VERSION_RE = r"[0-9][0-9.a-z_\-]+"

LIBRARIES = (
    "jquery",
    "jquery-migrate",
    "jquery-ui",
    "jquery-validation",
    "jquery-mobile",
    "jquery.datatables",
    "angularjs",
    "bootstrap",
    "lodash",
    "underscore.js",
    "moment.js",
    "handlebars",
    "mustache.js",
    "knockout",
    "backbone.js",
    "vue",
    "react",
    "react-dom",
    "DOMPurify",
    "dojo",
    "prototypejs",
    "YUI",
    "ember",
    "tinyMCE",
    "ckeditor",
    "axios",
    "markdown-it",
    "marked",
    "highlightjs",
    "chart.js",
    "select2",
    "pdf.js",
    "mathjax",
    "jszip",
    "swiper",
    "video.js",
    "d3",
    "mootools",
)


def _compiles(pattern: str) -> bool:
    try:
        re.compile(pattern.replace(VERSION_TOKEN, VERSION_RE))
    except re.error:
        return False
    return True


def _vulnerability(raw: dict[str, Any]) -> dict[str, Any]:
    identifiers = raw.get("identifiers", {})
    return {
        key: value
        for key, value in {
            "below": raw.get("below"),
            "atOrAbove": raw.get("atOrAbove"),
            "severity": raw.get("severity", "medium"),
            "cwe": raw.get("cwe", []),
            "cve": identifiers.get("CVE", []),
            "ghsa": identifiers.get("githubID"),
            "summary": identifiers.get("summary"),
            "info": raw.get("info", [])[:2],
        }.items()
        if value not in (None, [])
    }


def build(repository: dict[str, Any], ref: str) -> dict[str, Any]:
    libraries: dict[str, Any] = {}
    for name in LIBRARIES:
        entry = repository.get(name)
        if entry is None:
            continue
        extractors = {
            kind: [p for p in entry.get("extractors", {}).get(kind, []) if _compiles(p)]
            for kind in ("uri", "filename", "filecontent")
        }
        libraries[name] = {
            "extractors": {k: v for k, v in extractors.items() if v},
            "vulnerabilities": [_vulnerability(v) for v in entry.get("vulnerabilities", [])],
        }
    return {
        "source": "Retire.js signature repository (https://github.com/RetireJS/retire.js)",
        "license": "Apache-2.0",
        "ref": ref,
        "generated_at": datetime.now(UTC).date().isoformat(),
        "version_token": VERSION_TOKEN,
        "libraries": libraries,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", default="master")
    args = parser.parse_args(argv)
    url = SOURCE.format(ref=args.ref)
    with urllib.request.urlopen(url, timeout=30) as response:  # noqa: S310 - fixed https URL
        repository = json.load(response)
    data = build(repository, args.ref)
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    sys.stdout.write(f"wrote {len(data['libraries'])} libraries to {OUT}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
