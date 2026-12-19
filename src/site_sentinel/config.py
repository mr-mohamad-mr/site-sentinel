"""Typed, fail-fast settings loaded from ``SENTINEL_*`` environment variables."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, PositiveFloat, PositiveInt, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from site_sentinel import __version__

__all__ = ["Settings", "get_settings"]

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

    @field_validator("database_url")
    @classmethod
    def _async_driver_required(cls, value: str) -> str:
        if not value.startswith(("sqlite+aiosqlite://", "postgresql+asyncpg://")):
            msg = "database_url must use an async driver: sqlite+aiosqlite or postgresql+asyncpg"
            raise ValueError(msg)
        return value

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings instance (cached)."""
    return Settings()
