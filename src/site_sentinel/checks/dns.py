"""DNS email security (SPF, DMARC, DKIM hints) and CAA.

Rules follow RFC 7208 (SPF), RFC 7489 (DMARC), RFC 6376 (DKIM) and RFC 8659 (CAA), with the
operational guidance of the cold-email-deliverability skill: exactly one SPF record, the
10-lookup cap, the DMARC p=none -> quarantine -> reject ladder, and 2048-bit DKIM keys.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

from site_sentinel.checks.base import Check
from site_sentinel.checks.registry import default_registry
from site_sentinel.domain import Category, FindingDraft, Severity

if TYPE_CHECKING:
    from site_sentinel.engine.context import ScanContext

__all__ = [
    "COMMON_DKIM_SELECTORS",
    "CaaCheck",
    "DkimCheck",
    "DmarcCheck",
    "SpfCheck",
    "mail_domain",
    "parent_domains",
    "parse_tags",
]

OWASP_AUTH = "A07:2021"
OWASP_MISCONFIG = "A05:2021"
SPF_LOOKUP_LIMIT = 10
COMMON_DKIM_SELECTORS = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "s2",
    "mail",
    "dkim",
    "smtp",
)
_MIN_DKIM_BITS = 1024
_RECOMMENDED_DKIM_BITS = 2048


def _skip(hostname: str) -> bool:
    if hostname == "localhost" or hostname.endswith(".localhost") or "." not in hostname:
        return True
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return False
    return True


def mail_domain(hostname: str) -> str:
    """The domain mail is most likely sent from: the host without a leading ``www.``."""
    return hostname[4:] if hostname.startswith("www.") and hostname.count(".") >= 2 else hostname  # noqa: PLR2004


def parent_domains(hostname: str) -> list[str]:
    """``a.b.example.com`` -> [``a.b.example.com``, ``b.example.com``, ``example.com``]."""
    labels = hostname.split(".")
    return [".".join(labels[i:]) for i in range(max(1, len(labels) - 1))]


def parse_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, sep, value = part.strip().partition("=")
        if sep:
            tags[key.strip().lower()] = value.strip()
    return tags


@dataclass(frozen=True, slots=True)
class _Reporter:
    """Builds the SPF/DMARC findings, which share URL, domain, CWE and OWASP mapping."""

    check: Check
    url: str
    domain: str

    def __call__(
        self,
        title: str,
        severity: Severity,
        remediation: str,
        evidence: dict[str, object],
    ) -> FindingDraft:
        return self.check.finding(
            title=title,
            severity=severity,
            url=self.url,
            cwe=290,
            owasp=OWASP_AUTH,
            remediation=remediation,
            evidence={"domain": self.domain, **evidence},
        )


class _DnsCheck(Check):
    """Base for DNS checks: skipped for IPs, localhost and single-label names."""

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        if _skip(ctx.hostname):
            return []
        return await self.check(ctx, mail_domain(ctx.hostname))

    async def check(self, ctx: ScanContext, domain: str) -> Sequence[FindingDraft]:
        raise NotImplementedError


# ----------------------------------------------------------------------------- SPF

_LOOKUP_TERMS = re.compile(
    r"^[+\-~?]?(include:|a\b|a:|a/|mx\b|mx:|mx/|ptr\b|ptr:|exists:)|^redirect=", re.IGNORECASE
)


@default_registry.register
class SpfCheck(_DnsCheck):
    id = "dns.spf"
    name = "SPF record"
    category = Category.DNS
    description = "Exactly one SPF record exists and it ends in a strict -all/~all policy."

    async def check(self, ctx: ScanContext, domain: str) -> Sequence[FindingDraft]:
        records = [
            r for r in await ctx.dns.resolve(domain, "TXT") if r.lower().startswith("v=spf1")
        ]
        url = f"dns:{domain}"
        report = _Reporter(self, url, domain)
        if not records:
            return [
                report(
                    "No SPF record: anyone can send mail claiming to be this domain",
                    Severity.MEDIUM,
                    "Publish one TXT record such as 'v=spf1 include:<your provider> -all', or "
                    "'v=spf1 -all' if the domain sends no mail.",
                    {},
                )
            ]
        if len(records) > 1:
            return [
                report(
                    f"{len(records)} SPF records found: receivers treat this as a permanent error",
                    Severity.MEDIUM,
                    "Merge all mechanisms into a single 'v=spf1 ... -all' TXT record.",
                    {"records": records},
                )
            ]
        record = records[0]
        terms = record.split()[1:]
        findings: list[FindingDraft] = []
        qualifier_all = next((t.lower() for t in terms if t.lower().lstrip("+-~?") == "all"), None)
        if qualifier_all in {"+all", "all"}:
            findings.append(
                report(
                    "SPF record ends in +all (authorises every server)",
                    Severity.HIGH,
                    "Replace +all with -all (or ~all while rolling out).",
                    {"record": record},
                )
            )
        elif qualifier_all == "?all":
            findings.append(
                report(
                    "SPF record ends in ?all (neutral, no protection)",
                    Severity.MEDIUM,
                    "Replace ?all with -all (or ~all while rolling out).",
                    {"record": record},
                )
            )
        elif qualifier_all is None and not any(t.lower().startswith("redirect=") for t in terms):
            findings.append(
                report(
                    "SPF record has no 'all' mechanism",
                    Severity.LOW,
                    "End the record with -all.",
                    {"record": record},
                )
            )
        lookups = sum(1 for t in terms if _LOOKUP_TERMS.match(t))
        if lookups > SPF_LOOKUP_LIMIT:
            findings.append(
                report(
                    f"SPF record needs at least {lookups} DNS lookups (limit {SPF_LOOKUP_LIMIT})",
                    Severity.MEDIUM,
                    "Remove unused include: mechanisms or flatten the record; receivers return "
                    "permerror past 10 lookups and SPF silently fails.",
                    {"record": record, "top_level_lookups": lookups},
                )
            )
        if any(t.lower().lstrip("+-~?").startswith("ptr") for t in terms):
            findings.append(
                report(
                    "SPF record uses the deprecated ptr mechanism",
                    Severity.LOW,
                    "Replace ptr with ip4:/ip6:/include: mechanisms.",
                    {"record": record},
                )
            )
        return findings


# --------------------------------------------------------------------------- DMARC


@default_registry.register
class DmarcCheck(_DnsCheck):
    id = "dns.dmarc"
    name = "DMARC policy"
    category = Category.DNS
    description = "A DMARC record enforces quarantine/reject and asks for aggregate reports."

    async def check(self, ctx: ScanContext, domain: str) -> Sequence[FindingDraft]:
        # RFC 7489 6.6.3: fall back from the sending domain to its organisational domain.
        found_at = None
        records: list[str] = []
        for candidate in parent_domains(domain):
            records = [
                r
                for r in await ctx.dns.resolve(f"_dmarc.{candidate}", "TXT")
                if r.lower().replace(" ", "").startswith("v=dmarc1")
            ]
            if records:
                found_at = candidate
                break
        url = f"dns:_dmarc.{domain}"
        report = _Reporter(self, url, domain)
        if found_at is None:
            return [
                report(
                    "No DMARC record: spoofed mail is not rejected",
                    Severity.MEDIUM,
                    "Publish _dmarc TXT 'v=DMARC1; p=none; rua=mailto:dmarc@<domain>', "
                    "review the reports, then move to p=quarantine and p=reject.",
                    {},
                )
            ]
        if len(records) > 1:
            return [
                report(
                    "Multiple DMARC records: receivers ignore DMARC entirely",
                    Severity.MEDIUM,
                    "Keep exactly one _dmarc TXT record.",
                    {"records": records},
                )
            ]
        tags = parse_tags(records[0])
        evidence: dict[str, object] = {"record": records[0], "found_at": f"_dmarc.{found_at}"}
        findings: list[FindingDraft] = []
        policy = tags.get("p", "").lower()
        if policy not in {"quarantine", "reject"}:
            findings.append(
                report(
                    f"DMARC policy is p={policy or 'missing'} (monitoring only)",
                    Severity.LOW,
                    "After reviewing aggregate reports, move to p=quarantine then p=reject.",
                    evidence,
                )
            )
        pct = tags.get("pct", "100")
        if policy in {"quarantine", "reject"} and pct.isdigit() and int(pct) < 100:  # noqa: PLR2004
            findings.append(
                report(
                    f"DMARC policy only applies to {pct}% of mail",
                    Severity.LOW,
                    "Raise pct to 100 once reports are clean.",
                    evidence,
                )
            )
        if "rua" not in tags:
            findings.append(
                report(
                    "DMARC record has no rua= aggregate report address",
                    Severity.INFO,
                    "Add rua=mailto:<address> to see who sends as your domain.",
                    evidence,
                )
            )
        return findings


# ---------------------------------------------------------------------------- DKIM


def rsa_key_bits(public_key_b64: str) -> int | None:
    try:
        key = load_der_public_key(base64.b64decode(public_key_b64, validate=False))
    except (ValueError, TypeError):
        return None
    return key.key_size if isinstance(key, rsa.RSAPublicKey) else None


@default_registry.register
class DkimCheck(_DnsCheck):
    id = "dns.dkim"
    name = "DKIM keys (common selectors)"
    category = Category.DNS
    description = "DKIM keys published at common selectors are present and at least 1024 bits."

    async def check(self, ctx: ScanContext, domain: str) -> Sequence[FindingDraft]:
        url = f"dns:{domain}"
        keys: dict[str, str] = {}
        for selector in COMMON_DKIM_SELECTORS:
            for record in await ctx.dns.resolve(f"{selector}._domainkey.{domain}", "TXT"):
                if "p=" in record:
                    keys[selector] = record
                    break
        if not keys:
            return [
                self.finding(
                    title="No DKIM key found at common selectors",
                    severity=Severity.INFO,
                    url=url,
                    owasp=OWASP_AUTH,
                    remediation=(
                        "Hint only: selectors cannot be listed via DNS. Check your mail provider's "
                        "DKIM selector and publish its key (2048-bit recommended)."
                    ),
                    evidence={"domain": domain, "selectors_tried": list(COMMON_DKIM_SELECTORS)},
                )
            ]
        findings: list[FindingDraft] = []
        for selector, record in sorted(keys.items()):
            tags = parse_tags(record)
            key_type = tags.get("k", "rsa").lower()
            public = re.sub(r"\s+", "", tags.get("p", ""))
            if not public:
                continue  # an empty p= is a deliberately revoked key
            bits = rsa_key_bits(public) if key_type == "rsa" else None
            if bits is not None and bits < _RECOMMENDED_DKIM_BITS:
                findings.append(
                    self.finding(
                        title=f"DKIM key '{selector}' is only {bits} bits",
                        severity=Severity.MEDIUM if bits < _MIN_DKIM_BITS else Severity.LOW,
                        url=f"dns:{selector}._domainkey.{domain}",
                        cwe=326,
                        owasp=OWASP_AUTH,
                        remediation="Rotate to a 2048-bit RSA (or Ed25519) DKIM key.",
                        evidence={"domain": domain, "selector": selector, "bits": bits},
                    )
                )
        return findings


# ----------------------------------------------------------------------------- CAA


@default_registry.register
class CaaCheck(Check):
    id = "dns.caa"
    name = "CAA record"
    category = Category.DNS
    description = "CAA records restrict which certificate authorities may issue for the domain."

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        if _skip(ctx.hostname):
            return []
        # RFC 8659 3: the relevant record set is found by climbing towards the root.
        for candidate in parent_domains(ctx.hostname):
            records = await ctx.dns.resolve(candidate, "CAA")
            if records:
                return []
        return [
            self.finding(
                title="No CAA record: any certificate authority may issue certificates",
                severity=Severity.LOW,
                url=f"dns:{ctx.hostname}",
                cwe=295,
                owasp=OWASP_MISCONFIG,
                remediation='Publish CAA records for your CA(s), e.g. 0 issue "letsencrypt.org", '
                'plus 0 iodef "mailto:security@<domain>".',
                evidence={"checked": parent_domains(ctx.hostname)},
            )
        ]
