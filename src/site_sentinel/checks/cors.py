"""CORS misconfiguration screening (hunt-cors methodology, passive variant).

Each probe is a plain GET of the landing page with a crafted ``Origin`` header. Attacker
origins use the reserved ``.invalid`` TLD (RFC 6761), so nothing outside the target is ever
contacted. Browser rules decide severity: ``ACAO: *`` cannot be combined with credentials,
and ``ACAC: true`` only matters when the attacker origin is reflected.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from site_sentinel.checks.base import Check
from site_sentinel.checks.registry import default_registry
from site_sentinel.domain import Category, FindingDraft, Severity

if TYPE_CHECKING:
    from site_sentinel.engine.context import ScanContext

__all__ = ["CorsPolicyCheck", "probe_origins"]

ATTACKER_ORIGIN = "https://sitesentinel-cors-probe.invalid"
OWASP_ACCESS_CONTROL = "A01:2021"
_NOTE = (
    "Screening signal: confirm impact by reading an authenticated, sensitive response "
    "cross-origin in a browser; header reflection alone is not exploitation."
)


@dataclass(frozen=True, slots=True)
class _Probe:
    key: str
    origin: str
    describe: str


def probe_origins(hostname: str, *, https: bool) -> list[_Probe]:
    """The origin classes from hunt-cors Phase 2/3, specialised to ``hostname``."""
    probes = [
        _Probe("arbitrary", ATTACKER_ORIGIN, "an arbitrary attacker origin"),
        _Probe("null", "null", "the 'null' origin (sandboxed iframes, data: URLs)"),
        _Probe(
            "suffix",
            f"https://{hostname}.sitesentinel-cors-probe.invalid",
            "an origin that only starts with the site's host (unanchored regex)",
        ),
        _Probe(
            "prefix",
            f"https://sitesentinel{hostname}",
            "an origin that only ends with the site's host (missing dot separator)",
        ),
    ]
    if https:
        probes.append(
            _Probe("insecure", f"http://{hostname}", "the site's own plaintext http:// origin")
        )
    return probes


@default_registry.register
class CorsPolicyCheck(Check):
    id = "cors.policy"
    name = "CORS policy"
    category = Category.CORS
    description = (
        "Access-Control-Allow-Origin does not trust arbitrary, null or look-alike origins."
    )

    async def run(self, ctx: ScanContext) -> Sequence[FindingDraft]:
        url = ctx.url("/")
        findings: list[FindingDraft] = []
        for probe in probe_origins(ctx.hostname, https=ctx.is_https):
            response = await ctx.client.request(
                "GET", url, headers={"Origin": probe.origin}, follow_redirects=False
            )
            acao = (response.headers.get("access-control-allow-origin") or "").strip()
            credentials = (
                response.headers.get("access-control-allow-credentials") or ""
            ).strip().lower() == "true"
            if acao == "*":
                if probe.key == "arbitrary":
                    findings.append(self._wildcard(url, credentials=credentials))
                continue
            if acao != probe.origin:
                continue
            findings.append(self._reflected(url, probe, credentials=credentials))
        return findings

    def _wildcard(self, url: str, *, credentials: bool) -> FindingDraft:
        return self.finding(
            title="CORS allows any origin (Access-Control-Allow-Origin: *)",
            severity=Severity.INFO,
            url=url,
            cwe=942,
            owasp=OWASP_ACCESS_CONTROL,
            remediation=(
                "Fine for genuinely public, unauthenticated resources. Otherwise return an "
                "explicit allow-list of trusted origins."
            ),
            evidence={
                "access-control-allow-origin": "*",
                "access-control-allow-credentials": credentials,
                "note": "Browsers refuse credentialed reads of wildcard responses.",
            },
        )

    def _reflected(self, url: str, probe: _Probe, *, credentials: bool) -> FindingDraft:
        if credentials:
            severity = (
                Severity.HIGH
                if probe.key in {"arbitrary", "suffix", "prefix"}
                else (Severity.MEDIUM)
            )
            title = f"CORS trusts {probe.describe} with credentials"
        else:
            severity = Severity.LOW
            title = f"CORS reflects {probe.describe} (without credentials)"
        return self.finding(
            title=title,
            severity=severity,
            url=url,
            cwe=942,
            owasp=OWASP_ACCESS_CONTROL,
            remediation=(
                "Compare the Origin header against an exact allow-list of scheme://host[:port] "
                "values; never echo it back, never trust 'null', and only send "
                "Access-Control-Allow-Credentials: true for origins on that list."
            ),
            evidence={
                "probe": probe.key,
                "origin_sent": probe.origin,
                "access-control-allow-origin": probe.origin,
                "access-control-allow-credentials": credentials,
                "note": _NOTE,
            },
        )
