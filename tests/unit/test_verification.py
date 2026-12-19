from __future__ import annotations

import pytest
import respx

from site_sentinel.config import Settings
from site_sentinel.domain import VerificationMethod
from site_sentinel.engine.http import PoliteClient
from site_sentinel.verification import (
    OwnershipVerifier,
    dns_record_name,
    dns_txt_value,
    generate_token,
    is_local_dev_host,
    well_known_path,
)

TOKEN = "tok_abcdefghijklmnopqrstuvwx"


def _txt(records: dict[str, list[str]]):  # type: ignore[no-untyped-def]
    async def lookup(name: str) -> list[str]:
        return records.get(name, [])

    return lookup


def test_tokens_are_random_and_long() -> None:
    tokens = {generate_token() for _ in range(50)}
    assert len(tokens) == 50
    assert all(len(t) >= 32 for t in tokens)


def test_proof_locations() -> None:
    assert dns_record_name("example.com") == "_sitesentinel-challenge.example.com"
    assert dns_txt_value(TOKEN) == f"sitesentinel-verification={TOKEN}"
    assert well_known_path(TOKEN) == f"/.well-known/sitesentinel-{TOKEN}.txt"


async def test_dns_txt_proof(settings: Settings, client: PoliteClient) -> None:
    lookup = _txt({"_sitesentinel-challenge.example.com": ["v=spf1 -all", dns_txt_value(TOKEN)]})
    verifier = OwnershipVerifier(settings, client, txt_lookup=lookup)
    result = await verifier.verify(
        VerificationMethod.DNS_TXT,
        base_url="https://example.com",
        hostname="example.com",
        token=TOKEN,
    )
    assert result.ok


async def test_dns_txt_proof_for_another_token_fails(
    settings: Settings, client: PoliteClient
) -> None:
    lookup = _txt({"_sitesentinel-challenge.example.com": [dns_txt_value("someone-else")]})
    result = await OwnershipVerifier(settings, client, txt_lookup=lookup).verify_dns(
        "example.com", TOKEN
    )
    assert not result.ok
    assert "no matching TXT" in result.detail


@respx.mock
async def test_well_known_file_proof(settings: Settings, client: PoliteClient) -> None:
    respx.get(f"https://example.com{well_known_path(TOKEN)}").respond(200, text=f"{TOKEN}\n")
    result = await OwnershipVerifier(settings, client).verify(
        VerificationMethod.WELL_KNOWN_FILE,
        base_url="https://example.com",
        hostname="example.com",
        token=TOKEN,
    )
    assert result.ok


@pytest.mark.parametrize(
    ("status", "body", "detail"),
    [
        (404, "", "HTTP 404"),
        (200, "wrong", "does not match"),
        (200, f"{TOKEN}extra", "does not match"),
    ],
)
@respx.mock
async def test_well_known_file_failures(
    settings: Settings, client: PoliteClient, status: int, body: str, detail: str
) -> None:
    respx.get(f"https://example.com{well_known_path(TOKEN)}").respond(status, text=body)
    result = await OwnershipVerifier(settings, client).verify_file(
        "https://example.com", "example.com", TOKEN
    )
    assert not result.ok
    assert detail in result.detail


@respx.mock
async def test_well_known_proof_redirected_off_host_is_rejected(
    settings: Settings, client: PoliteClient
) -> None:
    path = well_known_path(TOKEN)
    respx.get(f"https://example.com{path}").respond(
        302, headers={"Location": f"https://attacker.example{path}"}
    )
    respx.get(f"https://attacker.example{path}").respond(200, text=TOKEN)
    result = await OwnershipVerifier(settings, client).verify_file(
        "https://example.com", "example.com", TOKEN
    )
    assert not result.ok
    assert "off-host" in result.detail


@respx.mock
async def test_well_known_transport_error_is_a_failed_proof(
    settings: Settings, client: PoliteClient
) -> None:
    respx.get(f"https://example.com{well_known_path(TOKEN)}").mock(side_effect=OSError("reset"))
    result = await OwnershipVerifier(settings, client).verify_file(
        "https://example.com", "example.com", TOKEN
    )
    assert not result.ok
    assert "fetch failed" in result.detail


@pytest.mark.parametrize(
    ("host", "local"),
    [
        ("localhost", True),
        ("demo.localhost", True),
        ("127.0.0.1", True),
        ("::1", True),
        ("example.com", False),
        ("10.0.0.1", False),
        ("localhost.example.com", False),
    ],
)
def test_is_local_dev_host(host: str, local: bool) -> None:
    assert is_local_dev_host(host) is local


@pytest.mark.parametrize(
    ("overrides", "host", "ok"),
    [
        ({"allow_private_targets": True}, "localhost", True),
        ({"allow_private_targets": False}, "localhost", False),
        ({"allow_private_targets": True, "environment": "production"}, "localhost", False),
        ({"allow_private_targets": True}, "example.com", False),
    ],
)
async def test_local_dev_verification_rules(
    settings: Settings, client: PoliteClient, overrides: dict[str, object], host: str, ok: bool
) -> None:
    verifier = OwnershipVerifier(settings.model_copy(update=overrides), client)
    result = await verifier.verify(
        VerificationMethod.LOCAL_DEV, base_url=f"http://{host}", hostname=host, token=TOKEN
    )
    assert result.ok is ok
