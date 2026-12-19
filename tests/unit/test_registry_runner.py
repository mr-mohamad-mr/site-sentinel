from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence

import pytest

from site_sentinel.checks import default_registry
from site_sentinel.checks.base import Check
from site_sentinel.checks.registry import CheckRegistry, DuplicateCheckError, UnknownCheckError
from site_sentinel.config import Settings
from site_sentinel.domain import Category, FindingDraft, Severity
from site_sentinel.engine.context import ScanContext
from site_sentinel.engine.runner import CheckRunner

MakeCtx = Callable[..., ScanContext]


class _Ok(Check):
    id = "headers.ok"
    name = "ok"
    category = Category.HEADERS

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        return [
            self.finding(title="low", severity=Severity.LOW, remediation="r", url=ctx.base_url),
            self.finding(title="high", severity=Severity.HIGH, remediation="r", url=ctx.base_url),
        ]


class _Boom(Check):
    id = "headers.boom"
    name = "boom"
    category = Category.HEADERS

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        raise RuntimeError("kaput")


class _Slow(Check):
    id = "tls.slow"
    name = "slow"
    category = Category.TLS

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        await asyncio.sleep(10)
        return []


class _Liar(Check):
    id = "cookies.liar"
    name = "liar"
    category = Category.COOKIES

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        return [
            FindingDraft(
                check_id="cookies.other",
                title="t",
                severity=Severity.LOW,
                category=Category.COOKIES,
                remediation="r",
                url=ctx.base_url,
            )
        ]


def _registry(*checks: type[Check]) -> CheckRegistry:
    registry = CheckRegistry()
    for check in checks:
        registry.register(check)
    return registry


def test_builtin_checks_are_registered_with_valid_ids() -> None:
    ids = [c.id for c in default_registry.all()]
    assert ids == sorted(ids)
    assert {
        "headers.csp",
        "headers.framing",
        "cookies.attributes",
        "tls.certificate",
        "tls.hsts",
        "tls.https",
        "tls.protocols",
    } <= set(ids)
    for check in default_registry.all():
        assert check.id.startswith(check.category.value + ".")
        assert check.name


def test_duplicate_ids_are_rejected() -> None:
    registry = _registry(_Ok)
    with pytest.raises(DuplicateCheckError):
        registry.register(_Ok)


def test_ids_must_match_category() -> None:
    class Wrong(_Ok):
        id = "tls.wrong"

    with pytest.raises(ValueError, match="prefixed"):
        CheckRegistry().register(Wrong)


def test_ids_must_be_well_formed() -> None:
    class Bad(_Ok):
        id = "Headers-Bad"

    with pytest.raises(ValueError, match="must declare an id"):
        CheckRegistry().register(Bad)


def test_lookup_and_selection() -> None:
    registry = _registry(_Ok, _Slow)
    assert len(registry) == 2
    assert "headers.ok" in registry
    assert [c.id for c in registry.by_category(Category.TLS)] == ["tls.slow"]
    assert [c.id for c in registry.select(["tls.slow", "tls.slow"])] == ["tls.slow"]
    with pytest.raises(UnknownCheckError):
        registry.get("nope.nope")


async def test_runner_isolates_crashes_and_timeouts(settings: Settings, make_ctx: MakeCtx) -> None:
    runner = CheckRunner(_registry(_Ok, _Boom, _Slow, _Liar), timeout_seconds=0.05)
    report = await runner.run(make_ctx())
    assert [f.title for f in report.findings] == ["high", "low"]  # most severe first
    assert report.errors["headers.boom"] == "RuntimeError: kaput"
    assert report.errors["tls.slow"].startswith("timed out")
    assert "emitted a finding" in report.errors["cookies.liar"]
    assert set(report.durations_ms) == {"headers.ok", "headers.boom", "tls.slow", "cookies.liar"}


async def test_runner_can_run_a_subset(make_ctx: MakeCtx) -> None:
    runner = CheckRunner(_registry(_Ok, _Boom), timeout_seconds=1)
    report = await runner.run(make_ctx(), only=["headers.ok"])
    assert report.errors == {}
    assert len(report.findings) == 2
