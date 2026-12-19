"""Real TLS handshakes against a throwaway local server with generated certificates."""

from __future__ import annotations

import asyncio
import ipaddress
import ssl
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from site_sentinel.engine.netguard import BlockedAddressError
from site_sentinel.engine.tls import SocketTlsProbe, hostname_matches

pytestmark = pytest.mark.integration


def _cert(tmp: Path, *, sans: list[x509.GeneralName], not_after: datetime) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SiteSentinel Test")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=30))
        .not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp / "cert.pem", tmp / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


Server = Callable[..., "asyncio.Future[tuple[int, Path]]"]


@pytest.fixture
async def tls_server(tmp_path: Path) -> AsyncIterator[Callable[..., object]]:
    servers: list[asyncio.Server] = []

    async def start(
        sans: list[x509.GeneralName], not_after: datetime | None = None
    ) -> tuple[int, Path]:
        cert, key = _cert(
            tmp_path, sans=sans, not_after=not_after or datetime.now(UTC) + timedelta(days=90)
        )
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(cert, key)

        async def handle(_r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            w.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
        servers.append(server)
        port = server.sockets[0].getsockname()[1]
        return port, cert

    yield start
    for server in servers:
        server.close()
        await server.wait_closed()


LOCAL_SANS: list[x509.GeneralName] = [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]


async def test_trusted_certificate(tls_server) -> None:  # type: ignore[no-untyped-def]
    port, cert = await tls_server(LOCAL_SANS)
    probe = SocketTlsProbe(timeout=5, allow_private=True, cafile=str(cert))
    info = await probe.probe("127.0.0.1", port)
    assert info.reachable
    assert info.chain_trusted
    assert info.hostname_matches is True
    assert info.protocol in {"TLSv1.2", "TLSv1.3"}
    assert info.san == ("127.0.0.1",)
    assert info.not_after is not None
    assert "TLSv1" not in info.legacy_accepted


async def test_self_signed_certificate_is_untrusted(tls_server) -> None:  # type: ignore[no-untyped-def]
    port, _cert = await tls_server(LOCAL_SANS)
    info = await SocketTlsProbe(timeout=5, allow_private=True).probe("127.0.0.1", port)
    assert info.reachable
    assert not info.chain_trusted
    assert info.chain_error
    assert info.hostname_matches is True


async def test_hostname_mismatch_is_detected(tls_server) -> None:  # type: ignore[no-untyped-def]
    port, cert = await tls_server([x509.DNSName("other.example")])
    probe = SocketTlsProbe(timeout=5, allow_private=True, cafile=str(cert))
    info = await probe.probe("127.0.0.1", port)
    assert info.chain_trusted
    assert info.hostname_matches is False


async def test_expired_certificate_reports_not_after(tls_server) -> None:  # type: ignore[no-untyped-def]
    expired = datetime.now(UTC) - timedelta(days=1)
    port, cert = await tls_server(LOCAL_SANS, not_after=expired)
    info = await SocketTlsProbe(timeout=5, allow_private=True, cafile=str(cert)).probe(
        "127.0.0.1", port
    )
    assert info.reachable
    assert info.not_after is not None
    assert info.not_after < datetime.now(UTC)


async def test_closed_port_is_unreachable() -> None:
    sock_server = await asyncio.start_server(lambda _r, _w: None, "127.0.0.1", 0)
    port = sock_server.sockets[0].getsockname()[1]
    sock_server.close()
    await sock_server.wait_closed()
    info = await SocketTlsProbe(timeout=2, allow_private=True).probe("127.0.0.1", port)
    assert not info.reachable
    assert info.error


async def test_probe_refuses_private_hosts_by_default() -> None:
    with pytest.raises(BlockedAddressError):
        await SocketTlsProbe(timeout=2, allow_private=False).probe("127.0.0.1", 443)


def test_wildcard_matching(tmp_path: Path) -> None:
    cert_path, _ = _cert(
        tmp_path,
        sans=[x509.DNSName("*.example.com"), x509.DNSName("example.org")],
        not_after=datetime.now(UTC) + timedelta(days=1),
    )
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    assert hostname_matches(cert, "www.example.com")
    assert hostname_matches(cert, "EXAMPLE.org.")
    assert not hostname_matches(cert, "example.com")
    assert not hostname_matches(cert, "a.b.example.com")
    assert not hostname_matches(cert, "127.0.0.1")
