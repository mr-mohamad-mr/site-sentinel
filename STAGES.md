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

## Stage 2 — Full check set, scoring, worker, API, CLI  `[x]` (2026-12-20)
- 27 checks (16 new): `cors.policy` (arbitrary/null/suffix/prefix/insecure-http origins),
  `disclosure.banners|stack_traces|exposed_files|directory_listing|source_maps`,
  `content.mixed_content|sri|open_redirect|js_libraries` (offline Retire.js subset),
  `configuration.http_methods|security_txt`, `dns.spf|dmarc|dkim|caa`.
- Crawler: same-origin, depth/page caps, RFC 9309 robots.txt (longest match, Allow wins ties,
  no `*` inheritance, 5xx = disallow all), skips logout/delete links; partial reads for probes.
- Scoring A–F per category + overall with critical/high caps; stable fingerprints; scan diffs.
- DB-backed worker (atomic claim, leases, stale recovery, dead-letter), scheduler for
  re-scans, post-scan notifications (HMAC-signed webhooks, SMTP only when configured).
- REST v1: API keys (SHA-256, prefix lookup) + server-side sessions (scrypt passwords,
  HttpOnly cookie, HMAC CSRF token), RBAC owner/viewer (404 for non-members), one error
  envelope (documented in OpenAPI with all three security schemes), pagination, security
  headers, report export JSON/SARIF/HTML.
- `sentinel` CLI: `scan` (re-verifies ownership first), `verify`, `checks`, `worker`,
  `user create`, `db upgrade`; table/json/sarif/html; exit 0/1/2/3/4; GitHub Action example.
- Migration `0002` (+ data-preserving upgrade test, drift test green).
- Result: **300 passed**, coverage 96.80%, ruff clean, ruff format clean, mypy strict clean
  (90 files).

## Stage 3 — Dashboard UI  `[x]` (2026-12-20)
- Server-rendered Jinja2 (auto-escape, no `|safe`) + vendored htmx 2.0.4 under `/ui`: sign-in,
  projects, targets with DNS/file ownership instructions and verify buttons, scheduled re-scans,
  scan queueing, scan detail (grades per category, diff vs previous scan, severity/category
  filters, findings with evidence + remediation, report links), scan-status polling fragment,
  members (RBAC), notification channels, API keys (shown once).
- Security: session-bound HMAC CSRF token + Origin/Referer check on every POST, pre-session
  nonce for login CSRF, signed flash cookie, strict CSP (no inline script/style), viewers get
  403 and strangers 404, secrets rendered once and never put in cookies/URLs.
- Accessibility: skip link, landmarks, `aria-current`, labelled forms, live regions, text next
  to every colour, focus-visible, reduced motion, light/dark.
- Bug fixed: `sentinel db upgrade` crashed (nested event loop); regression test added.
- Result: **315 passed**, coverage 96.96%, ruff + format + mypy strict clean (95 files).

## Stage 4 — Hardening, packaging, docs, CI  `[x]` (2026-12-21; publish pending)
- Demo: `site_sentinel.demo.target` (deliberately weak stdlib server, serves a fixed public
  ownership token), `sentinel demo target|seed` (idempotent; refuses production).
- Tests: `tests/e2e` scan the demo target over a real local socket (all planted weaknesses found,
  grade F, evidence keeps env-var names only), CLI gating + SARIF + exit codes, seed -> verify ->
  scan -> rescan -> empty diff, wrong-proof seed stays unverified, `db upgrade` + `demo seed`.
  `tests/unit/test_packaging.py` guards Dockerfile/Compose/CI/Dependabot/licence/no-legal-name.
- Packaging: multi-stage non-root Dockerfile, `compose.yaml` (db, migrate, api, worker,
  demo-target, seed profile; hardened, ports on 127.0.0.1), `scripts/compose_smoke.py`
  (run live against SQLite without Docker: succeeded, grade F, 28 findings).
- Bug found: `sentinel demo target` deadlocked on SIGTERM (shutdown() on the serving thread); fixed.
- Docs/legal: README ("Built with skills" 43 rows), architecture.svg (fireworks-tech-graph),
  MIT (Mamad Mirza), SECURITY.md, CONTRIBUTING, CHANGELOG, issue/PR templates, Dependabot.
- CI: matrix 3.11/3.12/3.13 (ruff, format, mypy, pytest+cov), pip-audit, Docker build + Compose smoke.
- Redis deliberately not in Compose: the queue is DB-backed (decision since stage 2).
- Result: **330 passed**, coverage 97.17%, ruff + format + mypy strict clean (102 files).
- Not run here: Docker, PostgreSQL, Python 3.11/3.13, pip-audit — verified in GitHub Actions at publish.

## Publish  `[x]` (2026-12-21)
Public repo mr-mohamad-mr/site-sentinel, push, CI green, About/topics, v1.0.0 (bump version),
CHANGELOG date, then cancel the build task.

Published: https://github.com/mr-mohamad-mr/site-sentinel (public). v1.0.0 released; CI all green on 6a89c24 (Python 3.11/3.12/3.13, pip-audit, Docker build + Compose smoke on PostgreSQL). First Docker run failed: worker inherited the API healthcheck; fixed in compose.yaml. 330 tests, coverage 97.17%.
