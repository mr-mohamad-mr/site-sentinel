from __future__ import annotations

import base64
from collections.abc import Callable

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from site_sentinel.checks.dns import (
    CaaCheck,
    DkimCheck,
    DmarcCheck,
    SpfCheck,
    mail_domain,
    parent_domains,
    parse_tags,
)
from site_sentinel.checks.registry import CheckRegistry
from site_sentinel.domain import Severity
from site_sentinel.engine.context import ScanContext
from site_sentinel.engine.dns import DnsLookupError, StaticDnsResolver
from site_sentinel.engine.runner import CheckRunner

MakeCtx = Callable[..., ScanContext]


def _zone(records: dict[tuple[str, str], list[str]]) -> StaticDnsResolver:
    return StaticDnsResolver(records)


def test_domain_helpers() -> None:
    assert mail_domain("www.example.com") == "example.com"
    assert mail_domain("www.com") == "www.com"
    assert mail_domain("app.example.com") == "app.example.com"
    assert parent_domains("a.b.example.com") == ["a.b.example.com", "b.example.com", "example.com"]
    assert parent_domains("example.com") == ["example.com"]
    assert parse_tags("v=DMARC1; p=reject ; rua=mailto:x@y") == {
        "v": "DMARC1",
        "p": "reject",
        "rua": "mailto:x@y",
    }


@pytest.mark.parametrize(
    ("records", "expected"),
    [
        ([], [("No SPF record", Severity.MEDIUM)]),
        (["v=spf1 -all", "v=spf1 include:x -all"], [("2 SPF records", Severity.MEDIUM)]),
        (["v=spf1 +all"], [("+all", Severity.HIGH)]),
        (["v=spf1 a ?all"], [("?all", Severity.MEDIUM)]),
        (["v=spf1 mx"], [("no 'all'", Severity.LOW)]),
        (["v=spf1 redirect=_spf.example.net"], []),
        (["v=spf1 include:_spf.google.com ~all"], []),
        (["google-site-verification=abc", "v=spf1 -all"], []),
        (["v=spf1 ptr -all"], [("ptr", Severity.LOW)]),
        (
            ["v=spf1 " + " ".join(f"include:s{i}.example" for i in range(11)) + " -all"],
            [("11 DNS lookups", Severity.MEDIUM)],
        ),
    ],
)
async def test_spf(
    make_ctx: MakeCtx, records: list[str], expected: list[tuple[str, Severity]]
) -> None:
    ctx = make_ctx(base_url="https://www.example.com", dns=_zone({("example.com", "TXT"): records}))
    findings = await SpfCheck().run(ctx)
    assert [(f.severity) for f in findings] == [s for _, s in expected]
    for finding, (needle, _sev) in zip(findings, expected, strict=True):
        assert needle in finding.title
        assert finding.evidence["domain"] == "example.com"


async def test_dmarc_missing_and_org_domain_fallback(make_ctx: MakeCtx) -> None:
    empty = make_ctx(base_url="https://app.example.com", dns=_zone({}))
    (missing,) = await DmarcCheck().run(empty)
    assert missing.severity is Severity.MEDIUM

    zone = _zone({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.com"]})
    ctx = make_ctx(base_url="https://app.example.com", dns=zone)
    assert await DmarcCheck().run(ctx) == []
    assert ("_dmarc.app.example.com", "TXT") in zone.queries


@pytest.mark.parametrize(
    ("record", "titles"),
    [
        ("v=DMARC1; p=none; rua=mailto:x@example.com", ["p=none"]),
        ("v=DMARC1; p=quarantine; pct=25; rua=mailto:x@example.com", ["25%"]),
        ("v=DMARC1; p=reject", ["no rua="]),
        ("v=DMARC1", ["p=missing", "no rua="]),
    ],
)
async def test_dmarc_policy_weaknesses(make_ctx: MakeCtx, record: str, titles: list[str]) -> None:
    ctx = make_ctx(dns=_zone({("_dmarc.example.com", "TXT"): [record]}))
    findings = await DmarcCheck().run(ctx)
    assert len(findings) == len(titles)
    for finding, needle in zip(findings, titles, strict=True):
        assert needle in finding.title


async def test_multiple_dmarc_records(make_ctx: MakeCtx) -> None:
    ctx = make_ctx(dns=_zone({("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none", "v=DMARC1"]}))
    (finding,) = await DmarcCheck().run(ctx)
    assert "Multiple DMARC" in finding.title


def _dkim_key(bits: int) -> str:
    # Only the public modulus size matters; build it directly (cryptography refuses to
    # *generate* keys under 1024 bits, which is exactly the weak case we must detect).
    public = rsa.RSAPublicNumbers(e=65537, n=(1 << (bits - 1)) | 0xFFFF_FFFF_FFFF_FFF1).public_key()
    der = public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


async def test_dkim_hint_and_key_strength(make_ctx: MakeCtx) -> None:
    (hint,) = await DkimCheck().run(make_ctx(dns=_zone({})))
    assert hint.severity is Severity.INFO
    assert "selector" in hint.remediation

    zone = _zone(
        {
            ("google._domainkey.example.com", "TXT"): [f"v=DKIM1; k=rsa; p={_dkim_key(1024)}"],
            ("selector1._domainkey.example.com", "TXT"): [f"v=DKIM1; p={_dkim_key(2048)}"],
            ("s1._domainkey.example.com", "TXT"): ["v=DKIM1; p="],  # revoked key
        }
    )
    (weak,) = await DkimCheck().run(make_ctx(dns=zone))
    assert weak.severity is Severity.LOW
    assert weak.evidence == {"domain": "example.com", "selector": "google", "bits": 1024}


async def test_dkim_very_weak_key_is_medium(make_ctx: MakeCtx) -> None:
    zone = _zone({("default._domainkey.example.com", "TXT"): [f"p={_dkim_key(512)}"]})
    (finding,) = await DkimCheck().run(make_ctx(dns=zone))
    assert finding.severity is Severity.MEDIUM


async def test_caa_climbs_to_the_parent(make_ctx: MakeCtx) -> None:
    ctx = make_ctx(base_url="https://www.example.com", dns=_zone({}))
    (finding,) = await CaaCheck().run(ctx)
    assert finding.severity is Severity.LOW
    zone = _zone({("example.com", "CAA"): ['0 issue "letsencrypt.org"']})
    assert await CaaCheck().run(make_ctx(base_url="https://www.example.com", dns=zone)) == []


@pytest.mark.parametrize(
    "base_url", ["https://127.0.0.1", "http://localhost:8000", "http://intranet"]
)
async def test_dns_checks_skip_ips_and_local_names(make_ctx: MakeCtx, base_url: str) -> None:
    zone = _zone({})
    ctx = make_ctx(base_url=base_url, dns=zone)
    for check in (SpfCheck(), DmarcCheck(), DkimCheck(), CaaCheck()):
        assert await check.run(ctx) == []
    assert zone.queries == []


async def test_dns_failure_is_a_check_error_not_a_false_finding(make_ctx: MakeCtx) -> None:
    registry = CheckRegistry()
    registry.register(SpfCheck)
    zone = StaticDnsResolver(failing={("example.com", "TXT")})
    report = await CheckRunner(registry, timeout_seconds=5).run(make_ctx(dns=zone))
    assert report.findings == []
    assert report.errors["dns.spf"].startswith("DnsLookupError")
    with pytest.raises(DnsLookupError):
        await zone.resolve("example.com", "TXT")


class _Answer:
    def __init__(self, records: list[object]) -> None:
        self._records = records

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(self._records)


class _Txt:
    strings = (b"v=spf1 ", b"-all")


class _Caa:
    def to_text(self) -> str:
        return '0 issue "letsencrypt.org"'


async def test_dnspython_resolver_maps_answers_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    import dns.asyncresolver  # noqa: PLC0415
    import dns.exception  # noqa: PLC0415
    import dns.resolver  # noqa: PLC0415

    from site_sentinel.engine.dns import DnspythonResolver  # noqa: PLC0415

    outcomes: dict[str, object] = {
        "txt.example": _Answer([_Txt()]),
        "caa.example": _Answer([_Caa()]),
        "nx.example": dns.resolver.NXDOMAIN(),  # type: ignore[no-untyped-call]
        "slow.example": dns.exception.Timeout(),  # type: ignore[no-untyped-call]
    }

    async def fake_resolve(_self: object, name: str, _rdtype: str, lifetime: float) -> object:
        outcome = outcomes[name]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", fake_resolve)
    resolver = DnspythonResolver(lifetime=1)
    assert await resolver.resolve("txt.example", "TXT") == ["v=spf1 -all"]
    assert await resolver.resolve("caa.example", "CAA") == ['0 issue "letsencrypt.org"']
    assert await resolver.resolve("nx.example", "TXT") == []
    with pytest.raises(DnsLookupError, match=r"slow\.example"):
        await resolver.resolve("slow.example", "TXT")
