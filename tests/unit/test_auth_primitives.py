from __future__ import annotations

import pytest

from site_sentinel.auth.credentials import (
    WeakPasswordError,
    csrf_token_for,
    hash_password,
    hash_token,
    new_api_key,
    split_api_key,
    validate_password,
    verify_password,
)
from site_sentinel.auth.service import normalize_email
from site_sentinel.auth.throttle import LoginThrottle
from site_sentinel.config import DEV_SECRET_KEY, Settings


def test_password_hash_roundtrip_and_format() -> None:
    stored = hash_password("correct horse battery", n=2**10)
    assert stored.startswith("scrypt$1024$8$1$")
    assert "correct" not in stored
    assert verify_password("correct horse battery", stored)
    assert not verify_password("wrong horse battery", stored)
    assert hash_password("same password!", n=2**10) != hash_password("same password!", n=2**10)


@pytest.mark.parametrize("stored", ["", "bcrypt$x", "scrypt$a$b$c$d$e", "scrypt$1024$8$1$!!$!!"])
def test_malformed_hashes_never_verify(stored: str) -> None:
    assert verify_password("anything", stored) is False


@pytest.mark.parametrize("password", ["short", "aaaaaaaaaaaaaaaa", "x" * 300])
def test_weak_passwords_rejected(password: str) -> None:
    with pytest.raises(WeakPasswordError):
        validate_password(password)


def test_api_key_shape_and_lookup_prefix() -> None:
    fresh = new_api_key()
    assert fresh.key.startswith(f"ss_{fresh.prefix}_")
    assert split_api_key(fresh.key) == fresh.prefix
    assert fresh.key_hash == hash_token(fresh.key)
    assert fresh.key not in fresh.key_hash
    for bad in ("", "ss_short_x", "xx_12345678_abc", "ss_12345678"):
        assert split_api_key(bad) is None


def test_csrf_token_is_bound_to_session_and_secret() -> None:
    token = csrf_token_for("session-a", "k" * 40)
    assert token == csrf_token_for("session-a", "k" * 40)
    assert token != csrf_token_for("session-b", "k" * 40)
    assert token != csrf_token_for("session-a", "z" * 40)


def test_email_normalisation() -> None:
    assert normalize_email("  Alice@Example.COM ") == "alice@example.com"
    for bad in ("", "nobody", "x@localhost", "@example.com"):
        with pytest.raises(ValueError, match="invalid e-mail"):
            normalize_email(bad)


def test_login_throttle_window() -> None:
    now = [0.0]
    throttle = LoginThrottle(2, 60, clock=lambda: now[0], max_keys=3)
    assert throttle.retry_after("a") == 0
    throttle.record_failure("a")
    throttle.record_failure("a")
    assert throttle.retry_after("a") == pytest.approx(60)
    now[0] = 30
    assert throttle.retry_after("a") == pytest.approx(30)
    now[0] = 61
    assert throttle.retry_after("a") == 0
    throttle.record_failure("a")
    throttle.reset("a")
    assert throttle.retry_after("a") == 0
    for key in ("k1", "k2", "k3", "k4"):  # bounded memory
        throttle.record_failure(key)
    assert throttle.retry_after("k4") == 0  # one failure < limit


def test_production_requires_a_real_secret_and_no_private_targets() -> None:
    with pytest.raises(ValueError, match="SENTINEL_SECRET_KEY"):
        Settings(environment="production")
    with pytest.raises(ValueError, match="SENTINEL_SECRET_KEY"):
        Settings(environment="production", secret_key="short")
    with pytest.raises(ValueError, match="allow_private_targets"):
        Settings(environment="production", secret_key="s" * 40, allow_private_targets=True)
    ok = Settings(environment="production", secret_key="s" * 40)
    assert ok.secret_key.get_secret_value() != DEV_SECRET_KEY
    assert ok.smtp_enabled is False
    assert Settings(smtp_host="smtp.example.com", smtp_from="s@example.com").smtp_enabled
