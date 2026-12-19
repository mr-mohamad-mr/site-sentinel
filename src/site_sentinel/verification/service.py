"""Ownership proofs. A target can only be scanned after one of these succeeds."""

from __future__ import annotations

import hmac
import ipaddress
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver

from site_sentinel.config import Settings
from site_sentinel.domain import VerificationMethod
from site_sentinel.engine.http import PoliteClient

__all__ = [
    "DNS_RECORD_PREFIX",
    "TXT_VALUE_PREFIX",
    "OwnershipVerifier",
    "TxtLookup",
    "VerificationResult",
    "dns_record_name",
    "dns_txt_value",
    "dnspython_txt_lookup",
    "generate_token",
    "is_local_dev_host",
    "well_known_path",
]

DNS_RECORD_PREFIX = "_sitesentinel-challenge"
TXT_VALUE_PREFIX = "sitesentinel-verification="
_MAX_PROOF_BYTES = 1024

TxtLookup = Callable[[str], Awaitable[list[str]]]


def generate_token(nbytes: int = 24) -> str:
    return secrets.token_urlsafe(nbytes)


def dns_record_name(hostname: str) -> str:
    return f"{DNS_RECORD_PREFIX}.{hostname}"


def dns_txt_value(token: str) -> str:
    return f"{TXT_VALUE_PREFIX}{token}"


def well_known_path(token: str) -> str:
    return f"/.well-known/sitesentinel-{token}.txt"


def is_local_dev_host(hostname: str) -> bool:
    if hostname == "localhost" or hostname.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


async def dnspython_txt_lookup(name: str) -> list[str]:
    resolver = dns.asyncresolver.Resolver()
    try:
        answer = await resolver.resolve(name, "TXT", lifetime=5.0)
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
    ):
        return []
    return [b"".join(rdata.strings).decode("utf-8", "replace") for rdata in answer]


@dataclass(frozen=True, slots=True)
class VerificationResult:
    ok: bool
    method: VerificationMethod
    detail: str


class OwnershipVerifier:
    def __init__(
        self,
        settings: Settings,
        client: PoliteClient,
        *,
        txt_lookup: TxtLookup = dnspython_txt_lookup,
    ) -> None:
        self._settings = settings
        self._client = client
        self._txt_lookup = txt_lookup

    async def verify(
        self, method: VerificationMethod, *, base_url: str, hostname: str, token: str
    ) -> VerificationResult:
        if method is VerificationMethod.DNS_TXT:
            return await self.verify_dns(hostname, token)
        if method is VerificationMethod.WELL_KNOWN_FILE:
            return await self.verify_file(base_url, hostname, token)
        return self.verify_local(hostname)

    async def verify_dns(self, hostname: str, token: str) -> VerificationResult:
        name = dns_record_name(hostname)
        expected = dns_txt_value(token)
        records = await self._txt_lookup(name)
        ok = any(hmac.compare_digest(r.strip(), expected) for r in records)
        detail = f"found TXT {expected!r} at {name}" if ok else f"no matching TXT record at {name}"
        return VerificationResult(ok=ok, method=VerificationMethod.DNS_TXT, detail=detail)

    async def verify_file(self, base_url: str, hostname: str, token: str) -> VerificationResult:
        url = base_url + well_known_path(token)
        method = VerificationMethod.WELL_KNOWN_FILE
        try:
            response = await self._client.get(url)
        except Exception as exc:  # noqa: BLE001 - any transport failure means "not verified"
            return VerificationResult(ok=False, method=method, detail=f"fetch failed: {exc}")
        final_host = urlsplit(response.url).hostname
        if final_host != hostname:
            return VerificationResult(
                ok=False, method=method, detail=f"proof redirected off-host to {final_host}"
            )
        if response.status_code != 200:  # noqa: PLR2004
            return VerificationResult(
                ok=False, method=method, detail=f"{url} returned HTTP {response.status_code}"
            )
        body = response.body[:_MAX_PROOF_BYTES].decode("utf-8", "replace").strip()
        ok = hmac.compare_digest(body, token)
        detail = "proof file matched" if ok else "proof file content does not match the token"
        return VerificationResult(ok=ok, method=method, detail=detail)

    def verify_local(self, hostname: str) -> VerificationResult:
        method = VerificationMethod.LOCAL_DEV
        if self._settings.is_production:
            return VerificationResult(
                ok=False, method=method, detail="local verification is disabled in production"
            )
        if not self._settings.allow_private_targets:
            return VerificationResult(
                ok=False,
                method=method,
                detail="enable SENTINEL_ALLOW_PRIVATE_TARGETS for local dev",
            )
        if not is_local_dev_host(hostname):
            return VerificationResult(
                ok=False, method=method, detail=f"{hostname} is not a loopback/localhost host"
            )
        return VerificationResult(ok=True, method=method, detail="local development target")
