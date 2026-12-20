"""Typed, fail-fast settings loaded from ``SENTINEL_*`` environment variables."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, PositiveFloat, PositiveInt, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from site_sentinel import __version__

__all__ = ["DEV_SECRET_KEY", "Settings", "get_settings"]

DEV_SECRET_KEY = "dev-only-insecure-secret-key-change-me"  # noqa: S105 - rejected in production
_MIN_SECRET_LENGTH = 32

DEFAULT_USER_AGENT = (
    f"SiteSentinel/{__version__} (+https://github.com/mr-mohamad-mr/site-sentinel; "
    "passive security scan of a verified site)"
)


class Settings(BaseSettings):
    """Application configuration. Validated once at start-up."""

    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        secrets_dir=None,
    )

    environment: Literal["development", "test", "production"] = "development"
    database_url: str = "sqlite+aiosqlite:///./sitesentinel.db"

    # Politeness and safety limits for outbound scanning traffic.
    user_agent: str = DEFAULT_USER_AGENT
    requests_per_second: PositiveFloat = 5.0
    burst: PositiveInt = 5
    max_concurrency_per_target: PositiveInt = Field(default=4, le=16)
    request_timeout_seconds: PositiveFloat = 10.0
    max_response_bytes: PositiveInt = 2_000_000
    max_redirects: int = Field(default=5, ge=0, le=10)
    check_timeout_seconds: PositiveFloat = 30.0

    # Loopback/private targets are refused unless explicitly allowed (dev/demo only).
    allow_private_targets: bool = False

    verification_token_bytes: int = Field(default=24, ge=16, le=64)

    # Crawler bounds (passive checks read the pages it collects).
    crawl_max_pages: int = Field(default=20, ge=1, le=200)
    crawl_max_depth: int = Field(default=2, ge=0, le=5)
    # Exposure probes read at most this many bytes of a candidate file.
    probe_max_bytes: PositiveInt = 65_536

    # Authentication. secret_key signs CSRF tokens; it must be set in production.
    secret_key: SecretStr = SecretStr(DEV_SECRET_KEY)
    session_ttl_hours: int = Field(default=12, ge=1, le=24 * 30)
    session_cookie_secure: bool = True
    login_attempts_per_minute: int = Field(default=5, ge=1, le=100)
    # Self-service sign-up over the API. Off by default: create users with the CLI.
    allow_registration: bool = False

    # Background worker / scheduler (a DB-backed queue: no Redis required).
    worker_poll_seconds: PositiveFloat = 5.0
    scan_lease_minutes: int = Field(default=30, ge=1, le=24 * 60)
    scan_max_attempts: int = Field(default=2, ge=1, le=10)

    # Notifications. Email is sent only when smtp_host and smtp_from are configured.
    smtp_host: str | None = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_from: str | None = None
    smtp_starttls: bool = True
    webhook_timeout_seconds: PositiveFloat = 10.0

    @field_validator("database_url")
    @classmethod
    def _async_driver_required(cls, value: str) -> str:
        if not value.startswith(("sqlite+aiosqlite://", "postgresql+asyncpg://")):
            msg = "database_url must use an async driver: sqlite+aiosqlite or postgresql+asyncpg"
            raise ValueError(msg)
        return value

    @model_validator(mode="after")
    def _production_requirements(self) -> Settings:
        if self.is_production:
            secret = self.secret_key.get_secret_value()
            if secret == DEV_SECRET_KEY or len(secret) < _MIN_SECRET_LENGTH:
                msg = f"SENTINEL_SECRET_KEY must be set to {_MIN_SECRET_LENGTH}+ random characters"
                raise ValueError(msg)
            if self.allow_private_targets:
                raise ValueError("allow_private_targets must stay off in production")
        return self

    @property
    def smtp_enabled(self) -> bool:
        return bool(self.smtp_host and self.smtp_from)

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings instance (cached)."""
    return Settings()
