"""SSRF guard: a scanner must never be usable to reach internal networks.

Every outbound request resolves the host first and refuses loopback, private, link-local
(incl. cloud metadata 169.254.169.254), multicast, reserved and unspecified addresses,
unless the operator explicitly enabled ``allow_private_targets`` for local development.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable

__all__ = [
    "BlockedAddressError",
    "Resolver",
    "ensure_public_host",
    "is_public_ip",
    "system_resolver",
]

Resolver = Callable[[str], Awaitable[list[str]]]


class BlockedAddressError(PermissionError):
    """The host resolves to an address SiteSentinel must not contact."""


def is_public_ip(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


async def system_resolver(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


async def ensure_public_host(
    host: str, *, allow_private: bool, resolver: Resolver = system_resolver
) -> list[str]:
    """Resolve ``host`` and raise :class:`BlockedAddressError` if any address is non-public.

    *All* resolved addresses must be public: a name that resolves to one public and one
    private address is refused, which defeats the simplest DNS-rebinding tricks.
    """
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        literal = None
    addresses = [str(literal)] if literal is not None else await resolver(host)
    if not addresses:
        raise BlockedAddressError(f"{host} did not resolve")
    if allow_private:
        return addresses
    blocked = [a for a in addresses if not is_public_ip(a)]
    if blocked:
        raise BlockedAddressError(
            f"{host} resolves to non-public address(es): {', '.join(blocked)}"
        )
    return addresses
