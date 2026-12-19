from __future__ import annotations

import pytest
from pydantic import ValidationError

from site_sentinel.config import DEFAULT_USER_AGENT, Settings
from site_sentinel.domain import Severity
from site_sentinel.urls import InvalidTargetURLError, normalize_target_url


def test_severity_orders_by_seriousness() -> None:
    assert Severity.INFO < Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL
    assert max([Severity.LOW, Severity.CRITICAL, Severity.MEDIUM]) is Severity.CRITICAL
    assert Severity.HIGH >= Severity.HIGH
    assert Severity.LOW <= Severity.MEDIUM


def test_severity_comparison_with_other_types_is_not_supported() -> None:
    with pytest.raises(TypeError):
        _ = Severity.LOW < 3


def test_settings_read_prefixed_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_REQUESTS_PER_SECOND", "2.5")
    monkeypatch.setenv("SENTINEL_ALLOW_PRIVATE_TARGETS", "true")
    settings = Settings(_env_file=None)
    assert settings.requests_per_second == 2.5
    assert settings.allow_private_targets is True
    assert settings.user_agent == DEFAULT_USER_AGENT
    assert "SiteSentinel/" in settings.user_agent


def test_settings_default_is_safe() -> None:
    settings = Settings(_env_file=None)
    assert settings.allow_private_targets is False
    assert settings.is_production is False


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("database_url", "sqlite:///sync-driver.db"),
        ("max_concurrency_per_target", 64),
        ("requests_per_second", 0),
        ("max_redirects", 50),
    ],
)
def test_settings_reject_unsafe_values(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **{field: value})  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://Example.COM/path?q=1#x", ("https://example.com", "example.com")),
        ("http://example.com:80/", ("http://example.com", "example.com")),
        ("https://example.com:443", ("https://example.com", "example.com")),
        ("https://example.com:8443/", ("https://example.com:8443", "example.com")),
        ("  https://example.com.  ", ("https://example.com", "example.com")),
        ("https://bücher.example", ("https://xn--bcher-kva.example", "xn--bcher-kva.example")),
        ("http://[::1]:8080/", ("http://[::1]:8080", "::1")),
    ],
)
def test_normalize_keeps_only_the_origin(raw: str, expected: tuple[str, str]) -> None:
    assert normalize_target_url(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "ftp://example.com",
        "javascript:alert(1)",
        "https://user:pass@example.com",
        "https://",
        "https://example.com:99999",
        "https://" + "a" * 2050,
    ],
)
def test_normalize_rejects_unsafe_urls(raw: str) -> None:
    with pytest.raises(InvalidTargetURLError):
        normalize_target_url(raw)
