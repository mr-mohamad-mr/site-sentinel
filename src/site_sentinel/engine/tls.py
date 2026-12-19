"""TLS probing: certificate validity, hostname match, negotiated and legacy protocol support.

The probe only performs TLS handshakes (no application data), so it is passive.
"""

from __future__ import annotations

import asyncio
import ipaddress
import ssl
import warnings
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from cryptography import x509
from cryptography.x509.oid import NameOID

from site_sentinel.engine.netguard import Resolver, ensure_public_host, system_resolver

__all__ = ["SocketTlsProbe", "TlsInfo", "TlsProbe", "hostname_matches"]

_HOSTNAME_MISMATCH = 62  # X509_V_ERR_HOSTNAME_MISMATCH
_IP_MISMATCH = 64  # X509_V_ERR_IP_ADDRESS_MISMATCH
LEGACY_PROTOCOLS: tuple[tuple[str, ssl.TLSVersion], ...] = (
    ("TLSv1", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
)


@dataclass(frozen=True, slots=True)
class TlsInfo:
    reachable: bool
    error: str | None = None
    protocol: str | None = None
    not_after: datetime | None = None
    subject_cn: str | None = None
    issuer_cn: str | None = None
    san: tuple[str, ...] = ()
    chain_trusted: bool = False
    chain_error: str | None = None
    hostname_matches: bool | None = None
    legacy_accepted: tuple[str, ...] = ()
    legacy_untestable: tuple[str, ...] = field(default=())


class TlsProbe(Protocol):
    async def probe(self, host: str, port: int) -> TlsInfo: ...


def _cn(name: x509.Name) -> str | None:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else None


def _sans(cert: x509.Certificate) -> tuple[list[str], list[str]]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return [], []
    value = ext.value
    dns = [d.lower() for d in value.get_values_for_type(x509.DNSName)]
    ips = [str(i) for i in value.get_values_for_type(x509.IPAddress)]
    return dns, ips


def hostname_matches(cert: x509.Certificate, host: str) -> bool:
    """RFC 6125 matching against SANs only (CN fallback is obsolete): one left-most wildcard."""
    dns, ips = _sans(cert)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        return str(ip) in ips
    host = host.lower().rstrip(".")
    for pattern in dns:
        if pattern == host:
            return True
        if pattern.startswith("*.") and "." in host:
            head, _, rest = host.partition(".")
            if head and rest == pattern[2:] and rest.count(".") >= 1:
                return True
    return False


class SocketTlsProbe:
    def __init__(
        self,
        *,
        timeout: float,
        allow_private: bool,
        resolver: Resolver = system_resolver,
        cafile: str | None = None,
    ) -> None:
        self._timeout = timeout
        self._allow_private = allow_private
        self._resolver = resolver
        self._cafile = cafile

    async def probe(self, host: str, port: int) -> TlsInfo:
        await ensure_public_host(host, allow_private=self._allow_private, resolver=self._resolver)
        verified_ctx = ssl.create_default_context(cafile=self._cafile)
        chain_trusted = True
        hostname_ok: bool | None = True
        chain_error: str | None = None
        try:
            protocol, der = await self._handshake(host, port, verified_ctx)
        except ssl.SSLCertVerificationError as exc:
            chain_error = exc.verify_message or str(exc)
            if exc.verify_code in {_HOSTNAME_MISMATCH, _IP_MISMATCH}:
                hostname_ok = False
            else:
                chain_trusted = False
                hostname_ok = None
            try:
                protocol, der = await self._handshake(host, port, _unverified_context())
            except (OSError, TimeoutError) as inner:
                return TlsInfo(reachable=False, error=_describe(inner))
        except (OSError, TimeoutError) as exc:
            return TlsInfo(reachable=False, error=_describe(exc))

        cert = x509.load_der_x509_certificate(der)
        if hostname_ok is None:
            hostname_ok = hostname_matches(cert, host)
        dns, ips = _sans(cert)
        accepted, untestable = await self._legacy(host, port)
        return TlsInfo(
            reachable=True,
            protocol=protocol,
            not_after=cert.not_valid_after_utc,
            subject_cn=_cn(cert.subject),
            issuer_cn=_cn(cert.issuer),
            san=tuple(dns + ips),
            chain_trusted=chain_trusted,
            chain_error=chain_error,
            hostname_matches=hostname_ok,
            legacy_accepted=accepted,
            legacy_untestable=untestable,
        )

    async def _handshake(self, host: str, port: int, ctx: ssl.SSLContext) -> tuple[str, bytes]:
        async with asyncio.timeout(self._timeout):
            _reader, writer = await asyncio.open_connection(
                host, port, ssl=ctx, server_hostname=host
            )
        try:
            ssl_object = writer.get_extra_info("ssl_object")
            protocol = str(ssl_object.version())
            der = ssl_object.getpeercert(binary_form=True)
        finally:
            writer.close()
            try:
                async with asyncio.timeout(self._timeout):
                    await writer.wait_closed()
            except (OSError, TimeoutError):
                pass
        if not der:
            raise ssl.SSLError("server presented no certificate")
        return protocol, bytes(der)

    async def _legacy(self, host: str, port: int) -> tuple[tuple[str, ...], tuple[str, ...]]:
        accepted: list[str] = []
        untestable: list[str] = []
        for label, version in LEGACY_PROTOCOLS:
            ctx = _unverified_context()
            try:
                # Deliberately configuring deprecated protocols: we are testing whether the
                # *server* still accepts them, so silence the client-side deprecation warning.
                with warnings.catch_warnings(action="ignore", category=DeprecationWarning):
                    ctx.minimum_version = version
                    ctx.maximum_version = version
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            except (ValueError, ssl.SSLError):
                untestable.append(label)
                continue
            try:
                with warnings.catch_warnings(action="ignore", category=DeprecationWarning):
                    await self._handshake(host, port, ctx)
            except ssl.SSLError as exc:
                if "NO_PROTOCOLS_AVAILABLE" in str(exc).upper():
                    untestable.append(label)  # the local OpenSSL build cannot speak it
                continue
            except (OSError, TimeoutError):
                continue
            accepted.append(label)
        return tuple(accepted), tuple(untestable)


def _unverified_context() -> ssl.SSLContext:
    # Used only to *inspect* a certificate that already failed verification; never to send data.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _describe(exc: BaseException) -> str:
    if isinstance(exc, TimeoutError):
        return "TLS handshake timed out"
    return f"{type(exc).__name__}: {exc}"
