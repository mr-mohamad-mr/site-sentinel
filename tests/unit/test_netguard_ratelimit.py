from __future__ import annotations

import asyncio

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from site_sentinel.engine.netguard import BlockedAddressError, ensure_public_host, is_public_ip
from site_sentinel.engine.ratelimit import TokenBucket


@pytest.mark.parametrize(
    ("address", "public"),
    [
        ("93.184.216.34", True),
        ("2606:2800:220:1:248:1893:25c8:1946", True),
        ("127.0.0.1", False),
        ("10.1.2.3", False),
        ("172.16.0.1", False),
        ("192.168.1.1", False),
        ("169.254.169.254", False),  # cloud metadata
        ("100.64.0.1", False),  # carrier-grade NAT
        ("0.0.0.0", False),
        ("::1", False),
        ("fd00::1", False),
        ("fe80::1", False),
        ("::ffff:127.0.0.1", False),  # IPv4-mapped loopback
        ("224.0.0.1", False),
    ],
)
def test_is_public_ip(address: str, public: bool) -> None:
    assert is_public_ip(address) is public


async def test_private_literal_is_blocked_without_dns() -> None:
    async def never(_host: str) -> list[str]:
        raise AssertionError("literal IPs must not be resolved")

    with pytest.raises(BlockedAddressError):
        await ensure_public_host("169.254.169.254", allow_private=False, resolver=never)


async def test_mixed_public_and_private_resolution_is_refused() -> None:
    async def rebinding(_host: str) -> list[str]:
        return ["93.184.216.34", "10.0.0.5"]

    with pytest.raises(BlockedAddressError, match=r"10\.0\.0\.5"):
        await ensure_public_host("evil.example", allow_private=False, resolver=rebinding)


async def test_unresolvable_host_is_refused() -> None:
    async def empty(_host: str) -> list[str]:
        return []

    with pytest.raises(BlockedAddressError):
        await ensure_public_host("nothing.example", allow_private=True, resolver=empty)


async def test_allow_private_permits_loopback_for_local_dev() -> None:
    assert await ensure_public_host("127.0.0.1", allow_private=True) == ["127.0.0.1"]


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


async def test_bucket_allows_burst_then_throttles_to_rate() -> None:
    clock = FakeClock()
    bucket = TokenBucket(rate=2.0, capacity=3, clock=clock, sleep=clock.sleep)
    for _ in range(3):
        await bucket.acquire()
    assert clock.sleeps == []
    await bucket.acquire()
    assert clock.sleeps == [pytest.approx(0.5)]
    await bucket.acquire()
    assert clock.now == pytest.approx(1.0)


async def test_bucket_refills_but_never_beyond_capacity() -> None:
    clock = FakeClock()
    bucket = TokenBucket(rate=1.0, capacity=2, clock=clock, sleep=clock.sleep)
    await bucket.acquire()
    clock.now += 100
    await bucket.acquire()
    await bucket.acquire()
    assert bucket.tokens == pytest.approx(0.0)
    assert clock.sleeps == []


def test_bucket_rejects_nonsense_configuration() -> None:
    with pytest.raises(ValueError, match="positive"):
        TokenBucket(rate=0, capacity=1)


@settings(max_examples=60, deadline=None)
@given(
    rate=st.floats(min_value=0.5, max_value=50),
    capacity=st.integers(min_value=1, max_value=10),
    n=st.integers(min_value=1, max_value=40),
)
def test_bucket_never_exceeds_rate_plus_burst(rate: float, capacity: int, n: int) -> None:
    clock = FakeClock()

    async def scenario() -> None:
        bucket = TokenBucket(rate=rate, capacity=capacity, clock=clock, sleep=clock.sleep)
        for _ in range(n):
            await bucket.acquire()
            assert bucket.tokens >= -1e-9

    asyncio.run(scenario())
    # n acquisitions can never finish faster than the bucket allows.
    minimum_elapsed = max(0.0, (n - capacity) / rate)
    assert clock.now >= minimum_elapsed - 1e-6
