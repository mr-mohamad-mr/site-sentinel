from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from site_sentinel.config import Settings
from site_sentinel.db import Base, create_engine, create_session_factory
from site_sentinel.engine.context import ScanContext
from site_sentinel.engine.dns import StaticDnsResolver
from site_sentinel.engine.http import PoliteClient
from site_sentinel.engine.tls import TlsInfo

PUBLIC_IP = "93.184.216.34"
FIXED_NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


async def public_resolver(_host: str) -> list[str]:
    """Pretend every hostname resolves to a public address (no real DNS in tests)."""
    return [PUBLIC_IP]


@dataclass
class FakeTlsProbe:
    info: TlsInfo = field(
        default_factory=lambda: TlsInfo(
            reachable=True,
            protocol="TLSv1.3",
            not_after=FIXED_NOW + timedelta(days=200),
            subject_cn="example.com",
            issuer_cn="Test CA",
            san=("example.com",),
            chain_trusted=True,
            hostname_matches=True,
        )
    )
    calls: int = 0

    async def probe(self, host: str, port: int) -> TlsInfo:
        self.calls += 1
        return self.info


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        environment="test",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'test.db'}",
        requests_per_second=1000,
        burst=100,
        request_timeout_seconds=5,
        check_timeout_seconds=5,
    )


@pytest.fixture
async def client(settings: Settings) -> AsyncIterator[PoliteClient]:
    async with PoliteClient(settings, resolver=public_resolver) as c:
        yield c


@pytest.fixture
def tls_probe() -> FakeTlsProbe:
    return FakeTlsProbe()


@pytest.fixture
def dns_zone() -> StaticDnsResolver:
    """An empty in-memory zone; tests add the records they need."""
    return StaticDnsResolver()


@pytest.fixture
def make_ctx(
    client: PoliteClient, settings: Settings, tls_probe: FakeTlsProbe, dns_zone: StaticDnsResolver
) -> Callable[..., ScanContext]:
    def _make(
        base_url: str = "https://example.com",
        now: datetime = FIXED_NOW,
        dns: StaticDnsResolver | None = None,
    ) -> ScanContext:
        return ScanContext(
            base_url=base_url,
            client=client,
            settings=settings,
            tls_probe=tls_probe,
            dns=dns or dns_zone,
            clock=lambda: now,
        )

    return _make


@pytest.fixture
async def session_factory(settings: Settings) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_engine(settings.database_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield create_session_factory(engine)
    await engine.dispose()
