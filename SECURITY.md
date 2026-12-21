# Security policy

## Responsible use

SiteSentinel is a security scanner. Scanning a system you do not own or have written permission
to test can be illegal. The tool is built to make the safe path the default:

- It refuses to scan a target until **ownership is proven** (DNS TXT record or a
  `/.well-known/sitesentinel-<token>.txt` file). Loopback/private targets work only when you
  explicitly enable development mode, and never in production.
- Checks are **passive and safe**: ordinary GET/HEAD/OPTIONS/TRACE requests and a small fixed set
  of exposure probes. No exploitation, no brute force, no denial of service, no state changes.
- It sends a clear `User-Agent`, rate-limits itself, caps per-target concurrency and honours
  `robots.txt` while crawling.

Do not remove or bypass these safeguards in a fork that you point at systems you do not own.
You are responsible for how you use the software. The deliberately weak demo target
(`sentinel demo target`, the `demo-target` Compose service) must never be exposed to a network
you do not control.

## Reporting a vulnerability in SiteSentinel

Please report suspected vulnerabilities **privately** through GitHub's "Report a vulnerability"
button (Security tab → Advisories) on <https://github.com/mr-mohamad-mr/site-sentinel>.
Do not open a public issue for security problems.

Include the version (`sentinel --version` or the `/healthz` output), how to reproduce, and the
impact you expect. You can expect an acknowledgement within a few days and a fix or a clear
explanation afterwards; this is a volunteer project, so there is no guaranteed SLA.

## Supported versions

Only the latest release receives security fixes.

## Scope notes

In scope: authentication/session/CSRF handling, RBAC bypass, SSRF-guard bypass, ownership
verification bypass, injection or XSS in the dashboard, secrets leaking into logs, reports or
evidence. Out of scope: findings in the demo target (they are intentional), and results that
require running with `SENTINEL_ALLOW_PRIVATE_TARGETS=true` against a hostile network.
