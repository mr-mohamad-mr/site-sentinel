"""DNS lookups for the email-security and CAA checks (injectable; tests never touch real DNS)."""

from __future__ import annotations

from typing import Protocol

import dns.asyncresolver
import dns.exception
import dns.resolver

__all__ = ["DnsLookupError", "DnsResolver", "DnspythonResolver", "StaticDnsResolver"]


class DnsLookupError(RuntimeError):
    """The lookup failed (timeout, SERVFAIL); distinct from "no such record"."""


class DnsResolver(Protocol):
    async def resolve(self, name: str, rdtype: str) -> list[str]:
        """Return the records' text (TXT strings joined), or ``[]`` when none exist."""
        ...


class DnspythonResolver:
    def __init__(self, *, lifetime: float = 5.0) -> None:
        self._lifetime = lifetime

    async def resolve(self, name: str, rdtype: str) -> list[str]:
        resolver = dns.asyncresolver.Resolver()
        try:
            answer = await resolver.resolve(name, rdtype, lifetime=self._lifetime)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
            raise DnsLookupError(f"{rdtype} lookup for {name} failed: {exc}") from exc
        if rdtype.upper() == "TXT":
            return [b"".join(r.strings).decode("utf-8", "replace") for r in answer]
        return [r.to_text() for r in answer]


class StaticDnsResolver:
    """An in-memory zone: ``{("example.com", "TXT"): ["v=spf1 -all"]}``. For tests and demos."""

    def __init__(
        self,
        records: dict[tuple[str, str], list[str]] | None = None,
        *,
        failing: set[tuple[str, str]] | None = None,
    ) -> None:
        self._records = {
            (n.lower().rstrip("."), t.upper()): v for (n, t), v in (records or {}).items()
        }
        self._failing = {(n.lower(), t.upper()) for n, t in (failing or set())}
        self.queries: list[tuple[str, str]] = []

    async def resolve(self, name: str, rdtype: str) -> list[str]:
        key = (name.lower().rstrip("."), rdtype.upper())
        self.queries.append(key)
        if key in self._failing:
            raise DnsLookupError(f"{rdtype} lookup for {name} failed")
        return list(self._records.get(key, []))
