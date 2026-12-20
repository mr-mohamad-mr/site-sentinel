from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from site_sentinel.diffing import diff_findings, fingerprint
from site_sentinel.domain import Category, FindingDraft, Severity
from site_sentinel.engine.execute import ScanOutcome
from site_sentinel.reporting import ScanReport, to_html, to_json, to_sarif, to_table
from site_sentinel.scoring import grade_for, score_findings


def _f(severity: Severity, category: Category = Category.HEADERS, **kw: Any) -> FindingDraft:
    return FindingDraft(
        check_id=kw.get("check_id", f"{category.value}.x"),
        title=kw.get("title", f"{severity.value} issue"),
        severity=severity,
        category=category,
        remediation=kw.get("remediation", "fix it"),
        url=kw.get("url", "https://example.com/"),
        cwe=kw.get("cwe", 693),
        owasp=kw.get("owasp", "A05:2021"),
        evidence=kw.get("evidence", {}),
    )


@pytest.mark.parametrize(
    ("score", "grade"),
    [(100, "A"), (90, "A"), (89, "B"), (80, "B"), (70, "C"), (60, "D"), (59, "F"), (0, "F")],
)
def test_grade_boundaries(score: int, grade: str) -> None:
    assert grade_for(score) == grade


def test_scores_per_category_and_caps() -> None:
    clean = score_findings([], {Category.TLS, Category.HEADERS})
    assert (clean.score, clean.grade) == (100, "A")
    assert set(clean.categories) == {"tls", "headers"}

    card = score_findings(
        [_f(Severity.MEDIUM), _f(Severity.LOW), _f(Severity.INFO)], {Category.TLS, Category.HEADERS}
    )
    assert card.categories["headers"].score == 87
    assert card.categories["headers"].counts == {"info": 1, "low": 1, "medium": 1}
    assert card.categories["tls"].score == 100
    assert card.score == 94  # mean of 87 and 100, rounded

    high = score_findings([_f(Severity.HIGH, Category.CORS)], {Category.CORS, Category.TLS})
    assert high.score == 79  # capped: a high issue cannot hide behind good categories
    critical = score_findings([_f(Severity.CRITICAL, Category.DISCLOSURE)], {Category.TLS})
    assert critical.grade == "F"
    assert "disclosure" in critical.categories  # categories with findings are always listed

    floor = score_findings([_f(Severity.CRITICAL)] * 5, {Category.HEADERS})
    assert floor.categories["headers"].score == 0
    assert score_findings([], []).score == 100


def test_fingerprint_is_stable_across_counts_and_fragments() -> None:
    a = fingerprint("dns.spf", "dns:example.com", "SPF record needs at least 11 DNS lookups")
    b = fingerprint("dns.spf", "dns:example.com", "SPF record needs at least 12 DNS lookups")
    assert a == b
    assert fingerprint("x.y", "https://EXAMPLE.com/#top", "T") == fingerprint(
        "x.y", "https://example.com/", "T"
    )
    assert fingerprint("x.y", "https://example.com/a", "T") != fingerprint(
        "x.y", "https://example.com/b", "T"
    )


def test_diff_new_fixed_unchanged() -> None:
    kept, gone, added = (
        _f(Severity.LOW, title="kept"),
        _f(Severity.LOW, title="gone"),
        _f(Severity.HIGH, title="added"),
    )
    diff = diff_findings([kept, gone], [kept, added])
    assert diff.new == [added]
    assert diff.fixed == [gone]
    assert diff.unchanged == [kept]
    assert diff.changed
    assert not diff_findings([kept], [kept]).changed


def _report() -> ScanReport:
    now = datetime(2026, 6, 1, tzinfo=UTC)
    findings = [
        _f(Severity.HIGH, Category.CORS, check_id="cors.policy", title="CORS trusts <script>x"),
        _f(Severity.LOW, Category.CORS, check_id="cors.policy", title="second"),
        _f(
            Severity.MEDIUM,
            check_id="headers.csp",
            evidence={"policy": "<img src=x onerror=alert(1)>"},
        ),
        _f(Severity.INFO, Category.CONFIGURATION, check_id="configuration.security_txt", cwe=None),
    ]
    outcome = ScanOutcome(
        base_url="https://example.com",
        started_at=now,
        finished_at=now,
        checks_run=["cors.policy", "headers.csp", "configuration.security_txt"],
        findings=findings,
        errors={"tls.certificate": "TimeoutError: slow"},
        score=score_findings(findings, {Category.CORS, Category.HEADERS, Category.CONFIGURATION}),
        request_count=7,
    )
    return ScanReport.from_outcome(outcome)


def test_json_report() -> None:
    data = to_json(_report())
    assert data["counts"] == {"info": 1, "low": 1, "medium": 1, "high": 1, "critical": 0}
    assert [f["severity"] for f in data["findings"]] == ["high", "medium", "low", "info"]
    assert data["check_errors"] == {"tls.certificate": "TimeoutError: slow"}
    json.dumps(data)  # fully serialisable


def _resolve_level(result: dict[str, Any], run: dict[str, Any]) -> str:
    """The sarif-parsing skill's resolver: result.level, else the rule default, else warning."""
    if result.get("kind", "fail") != "fail":
        return "none"
    if result.get("level"):
        return str(result["level"])
    rules = run["tool"]["driver"]["rules"]
    return str(rules[result["ruleIndex"]]["defaultConfiguration"]["level"])


def test_sarif_is_unambiguous_for_ci_gates() -> None:
    sarif = to_sarif(_report())
    assert sarif["version"] == "2.1.0"
    (run,) = sarif["runs"]
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == sorted(r["id"] for r in rules)
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert len(result["partialFingerprints"]["siteSentinelFinding/v1"]) == 64
        assert result["level"] in {"error", "warning", "note"}
        stripped = {k: v for k, v in result.items() if k != "level"}
        # Even a consumer that ignores result.level gets a severity from the rule.
        assert _resolve_level(stripped, run) in {"error", "warning", "note"}
    cors_rule = next(r for r in rules if r["id"] == "cors.policy")
    assert cors_rule["defaultConfiguration"]["level"] == "error"  # worst finding of the rule
    assert cors_rule["properties"]["security-severity"] == "8.0"
    assert "external/cwe/cwe-693" in cors_rule["properties"]["tags"]
    (invocation,) = run["invocations"]
    assert invocation["toolExecutionNotifications"][0]["message"]["text"].startswith(
        "tls.certificate"
    )


def test_html_report_escapes_everything_and_locks_down_scripts() -> None:
    html = to_html(_report())
    assert "<script>x" not in html
    assert "&lt;script&gt;x" in html
    assert "<img src=x" not in html
    assert "default-src 'none'" in html
    assert "Grade" not in html or "grade" in html.lower()
    assert "tls.certificate" in html


def test_table_report() -> None:
    table = to_table(_report())
    assert table.splitlines()[0] == "SiteSentinel 0.1.0 - https://example.com"
    assert "HIGH" in table
    assert "Check errors:" in table
    empty = ScanReport(
        target="https://x.example",
        status="succeeded",
        score=None,
        grade=None,
        categories={},
        findings=[],
        checks_run=[],
        check_errors={},
    )
    assert "No findings." in to_table(empty)
    assert "Grade - (-/100)" in to_table(empty)


def test_severity_parse() -> None:
    assert Severity.parse(" High ") is Severity.HIGH
    with pytest.raises(ValueError, match="expected one of"):
        Severity.parse("severe")
