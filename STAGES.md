# SiteSentinel build stages

Status legend: `[x]` done and verified, `[ ]` not started. Test counts are exact `pytest` totals.

## Stage 1 — Architecture + backend core  `[x]` (2026-12-19)
- `src/` layout, typed settings (`SENTINEL_*`, fail-fast validation), async SQLAlchemy 2 models
  (projects, targets, scans, findings) + Alembic `0001` with a drift test (models == migrations).
- Ownership verification: DNS TXT (`_sitesentinel-challenge.<host>`), well-known file
  (`/.well-known/sitesentinel-<token>.txt`, off-host redirects rejected), local-dev mode
  (loopback only, never in production). Scans are refused at enqueue *and* execution time.
- `Check` plugin interface + registry (ids `<category>.<name>`, duplicates rejected).
- Engine: `PoliteClient` (User-Agent, token bucket, per-target concurrency cap, timeouts,
  response-size cap, SSRF guard re-checked on every redirect hop), `CheckRunner` (concurrent,
  per-check timeout, crash isolation), memoised `ScanContext`.
- Checks: `headers.csp`, `headers.framing`, `headers.content_type_options`,
  `headers.referrer_policy`, `headers.permissions_policy`, `headers.cross_origin`,
  `tls.https`, `tls.certificate`, `tls.protocols`, `tls.hsts`, `cookies.attributes`.
- Tooling: ruff (`select = ALL`), mypy `--strict`, pytest + respx + Hypothesis, real local TLS
  server tests with generated certificates; no real external hosts in tests.
- Result: **153 passed**, coverage 96.30%, ruff clean, mypy strict clean (47 files).

## Stage 2 — Full check set, scoring, worker, API, CLI  `[ ]`
CORS, information disclosure (banners, stack traces, .git/.env/backups, directory listing,
source maps), mixed content, open redirect (safe probe), HTTP methods (TRACE), security.txt,
DNS email security (SPF/DMARC/DKIM hints/CAA), SRI, outdated JS libraries (bundled offline
signatures), crawler with depth/page limits + robots.txt; A–F scoring per category and overall,
scan diffs/history, worker + scheduled re-scans, REST v1 with API keys (hashed) + sessions +
RBAC (owner/viewer), report export (JSON/SARIF/HTML), webhook/SMTP notifications,
`sentinel` CLI (`scan`, `verify`, table/json/sarif, severity-threshold exit codes).

## Stage 3 — Dashboard UI  `[ ]`
Server-rendered Jinja2 + htmx: targets, verification, scans, findings with evidence and
remediation, history, settings. Accessible, escaped, CSRF-protected.

## Stage 4 — Hardening, packaging, docs, CI, publish  `[ ]`
Unit + integration + API + e2e against a deliberately weak demo app, demo seed command,
Docker Compose (api, worker, db, redis, demo-target), README, CI matrix 3.11/3.12/3.13
(ruff, mypy, pytest+coverage, pip-audit, Docker build), MIT licence (Mamad Mirza),
SECURITY.md with responsible-use policy. Then publish.
