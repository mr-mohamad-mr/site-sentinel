"""Report exporters: JSON, SARIF 2.1.0, self-contained HTML and a plain-text table.

SARIF follows the sarif-parsing skill's lessons so gates downstream cannot misread it:
every result carries an explicit ``level`` (consumers that ignore rule defaults still see
the severity), rules also carry ``defaultConfiguration.level`` and ``security-severity``
(GitHub code scanning), results join rules by both ``ruleId`` and ``ruleIndex``, and the
stable finding fingerprint goes into ``partialFingerprints`` for baselines.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape

from site_sentinel import __version__
from site_sentinel.checks.registry import CheckRegistry, UnknownCheckError, default_registry
from site_sentinel.domain import Severity
from site_sentinel.reporting.model import ReportFinding, ScanReport

__all__ = [
    "SARIF_SCHEMA",
    "to_html",
    "to_json",
    "to_sarif",
    "to_table",
]

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/mr-mohamad-mr/site-sentinel"
FINGERPRINT_KEY = "siteSentinelFinding/v1"

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub maps security-severity: >= 9 critical, >= 7 high, >= 4 medium, > 0 low.
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def to_json(report: ScanReport) -> dict[str, Any]:
    return {
        "tool": {"name": "SiteSentinel", "version": report.tool_version},
        "target": report.target,
        "scan_id": report.scan_id,
        "status": report.status,
        "started_at": _iso(report.started_at),
        "finished_at": _iso(report.finished_at),
        "generated_at": _iso(report.generated_at),
        "score": report.score,
        "grade": report.grade,
        "categories": report.categories,
        "counts": report.counts(),
        "checks_run": report.checks_run,
        "check_errors": report.check_errors,
        "findings": [f.as_dict() for f in report.findings],
    }


def _tags(finding: ReportFinding) -> list[str]:
    tags = ["security", finding.category.value]
    if finding.cwe:
        tags.append(f"external/cwe/cwe-{finding.cwe}")
    if finding.owasp:
        tags.append(f"owasp-{finding.owasp}")
    return tags


def _rule(check_id: str, findings: list[ReportFinding], registry: CheckRegistry) -> dict[str, Any]:
    worst = max(f.severity for f in findings)
    try:
        check = registry.get(check_id)
        name, description = check.name, check.description or check.name
    except UnknownCheckError:
        name, description = check_id, check_id
    tags = sorted({t for f in findings for t in _tags(f)})
    return {
        "id": check_id,
        "name": "".join(part.capitalize() for part in check_id.replace(".", "_").split("_")),
        "shortDescription": {"text": name},
        "fullDescription": {"text": description},
        "help": {"text": findings[0].remediation},
        "helpUri": f"{INFORMATION_URI}#checks",
        "defaultConfiguration": {"level": _SARIF_LEVEL[worst]},
        "properties": {"tags": tags, "security-severity": _SECURITY_SEVERITY[worst]},
    }


def to_sarif(report: ScanReport, registry: CheckRegistry = default_registry) -> dict[str, Any]:
    by_rule: dict[str, list[ReportFinding]] = {}
    for finding in report.findings:
        by_rule.setdefault(finding.check_id, []).append(finding)
    rule_ids = sorted(by_rule)
    rules = [_rule(rule_id, by_rule[rule_id], registry) for rule_id in rule_ids]
    results = [
        {
            "ruleId": f.check_id,
            "ruleIndex": rule_ids.index(f.check_id),
            "kind": "fail",
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title}. Fix: {f.remediation}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.url}}}],
            "partialFingerprints": {FINGERPRINT_KEY: f.fingerprint},
            "properties": {
                "severity": f.severity.value,
                "category": f.category.value,
                "cwe": f.cwe,
                "owasp": f.owasp,
                "evidence": f.evidence,
                "security-severity": _SECURITY_SEVERITY[f.severity],
            },
        }
        for f in report.findings
    ]
    notifications = [
        {"level": "error", "message": {"text": f"{check_id}: {error}"}}
        for check_id, error in sorted(report.check_errors.items())
    ]
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SiteSentinel",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": report.status == "succeeded",
                        "startTimeUtc": _iso(report.started_at),
                        "endTimeUtc": _iso(report.finished_at),
                        "toolExecutionNotifications": notifications,
                    }
                ],
                "automationDetails": {"id": f"site-sentinel/{report.target}/"},
                "properties": {
                    "target": report.target,
                    "score": report.score,
                    "grade": report.grade,
                },
                "results": results,
            }
        ],
    }


_env = Environment(
    loader=PackageLoader("site_sentinel.reporting", "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
    trim_blocks=True,
    lstrip_blocks=True,
)


def to_html(report: ScanReport) -> str:
    """A single self-contained HTML file. Every value is autoescaped by Jinja2."""
    template = _env.get_template("report.html.j2")
    return template.render(
        report=report,
        counts=report.counts(),
        evidence_json=lambda e: json.dumps(e, indent=2, sort_keys=True, default=str),
    )


def to_table(report: ScanReport) -> str:
    """A compact, fixed-width text summary for terminals and CI logs."""
    score = report.score if report.score is not None else "-"
    lines = [
        f"SiteSentinel {report.tool_version} - {report.target}",
        f"Grade {report.grade or '-'} ({score}/100) - {len(report.findings)} findings",
        "",
    ]
    if report.findings:
        width = max(len(f.check_id) for f in report.findings)
        lines.append(f"{'SEVERITY':<9} {'CHECK':<{width}} TITLE")
        lines.extend(
            f"{f.severity.value.upper():<9} {f.check_id:<{width}} {f.title}"
            for f in report.findings
        )
    else:
        lines.append("No findings.")
    if report.check_errors:
        lines.extend(["", "Check errors:"])
        lines.extend(f"  {cid}: {err}" for cid, err in sorted(report.check_errors.items()))
    return "\n".join(lines) + "\n"
