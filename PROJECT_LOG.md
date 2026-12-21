# Project log

## 2026-12-19 — Stage 1
- Skills applied (from the agent-skills index, installed outside the repo): fastapi,
  async-python-patterns, blocking-io-guard, sqlalchemy-alembic-expert-best-practices-code-review,
  python-testing-patterns, tdd, python-type-safety, modern-python, python-project-structure,
  python-configuration, code-security, security-review, hunt-clickjacking.
- Decision: verification proof is per *origin host*; target URLs are normalised to the origin
  and userinfo is rejected so credentials are never stored.
- Decision: enums stored as VARCHAR + CHECK (non-native) so SQLite and PostgreSQL match.
- Decision: mypy kept (strict) instead of ty — the brief requires mypy strict.
- Bug found by Hypothesis: the token bucket could spin forever on float rounding when the
  balance sat a hair below 1.0. Fixed with an epsilon; property test now guards it.
- Clickjacking findings are labelled a *screening signal* (per hunt-clickjacking): header
  absence alone is not proof of an exploitable issue.
- Not run here: PostgreSQL/asyncpg (tests use SQLite); Python 3.11/3.13 (sandbox has 3.12).
  Both get verified in GitHub Actions in stage 4.
- Result: 153 passed, coverage 96.30%, ruff + mypy strict clean.

## 2026-12-20 — Stage 2
- Skills applied (fresh index, installed outside the repo): hunt-cors, hunt-open-redirect,
  hunt-source-leak (elementalsouls/Claude-BugHunter), email-security (zhaoxuya520/reverse-skill),
  cold-email-deliverability (mbfinotti/sales-skills), robots-txt (kostja94/marketing-skills),
  api-design-principles, auth-implementation-patterns, python-background-jobs,
  python-error-handling, openapi-spec-generation (wshobson/agents), sarif-parsing
  (trailofbits/skills), security-audit (cloudflare/security-audit-skill),
  security-and-hardening (addyosmani/agent-skills).
- Decision: DB-backed queue instead of arq/Redis (no extra service; leases + atomic claim).
- Decision: argparse CLI (no extra dependency); scrypt from the stdlib for passwords.
- Decision: the CLI is stateless; the ownership token is passed per run and re-verified.
- Decision: robots.txt governs crawling; the fixed exposure probes (~20 paths) run because
  ownership is proven. Attacker origins/redirect targets use the reserved .invalid TLD.
- Bugs found by tests/smoke runs and fixed: (1) SQLite batch migrations with foreign keys ON
  cascade-deleted child rows (scans/findings) when parent tables were rebuilt — migrations now
  run with PRAGMA foreign_keys=OFF, guarded by a data-preserving upgrade test; (2) httpx
  honoured HTTP(S)_PROXY, which would bypass the SSRF guard — scan and webhook clients now use
  trust_env=False (live smoke test against a local server); (3) greedy version capture read
  "jquery-1.12.4.min.js" as 1.12.4.min; (4) corrupt scrypt hashes raised instead of failing
  closed; (5) coverage under-counted async DB code until greenlet concurrency was enabled.
- Not run here: PostgreSQL/asyncpg, Redis (not used), Docker, Python 3.11/3.13 — verified in
  GitHub Actions in stage 4. No real external hosts in tests (respx, StaticDnsResolver).
- Result: 300 passed, coverage 96.80%, ruff + format + mypy strict clean.

## 2026-12-20 — Stage 3
- Skills applied (fresh index, installed outside the repo): htmx (Mindrally/skills),
  frontend-ui-engineering (addyosmani/agent-skills), accessibility (addyosmani/web-quality-skills),
  web-design-guidelines (vercel-labs/agent-skills), frontend-design (anthropics/skills),
  hunt-ssti (elementalsouls/Claude-BugHunter), better-auth security (better-auth/skills, principles only).
- Decision: UI calls the same services/RBAC helpers as the REST API (no HTTP self-calls); `ui/`
  routes are excluded from OpenAPI. Forms are plain POST + redirect (works without JS); htmx only
  enhances (status polling, boosted filter, confirms).
- Decision: htmx vendored (no CDN) so the CSP stays `script-src 'self'`; htmx eval/script tags off.
- Decision: no python-multipart dependency; urlencoded forms are parsed (64 KB cap) by hand.
- Decision: one-time secrets (API key, webhook secret) are rendered in the POST response, never
  redirected through a cookie or URL; flash messages use an HMAC-signed cookie.
- Refactor: `scanning.queue_scan` shared by API and UI; `set_session_cookie` shared; added `uvicorn` dependency.
- Bug found by the live smoke run: `sentinel db upgrade` raised "asyncio.run() cannot be called
  from a running event loop" (the unit test called it outside the loop). Fixed with
  `asyncio.to_thread`; regression test goes through `main()`.
- Not run here: real browser / Lighthouse / axe (no browser in the sandbox) — accessibility was
  built to the skill's checklist and checked through HTML assertions only; verify with axe in
  stage 4 if possible. PostgreSQL, Docker, Python 3.11/3.13 still pending GitHub Actions.
- Result: 315 passed, coverage 96.96%, ruff + format + mypy strict clean.

## 2026-12-21 — Stage 4
- Skills (fresh index, installed outside the repo): docker-patterns (affaan-m/ecc),
  docker-compose-patterns (docker/skills), github-actions-templates (wshobson/agents), dependabot
  (github/awesome-copilot), readme-optimization + oss-launch (samber/developer-relations-skills),
  changelog-automation + python-packaging (wshobson/agents), fireworks-tech-graph
  (yizhiyanhua-ai/fireworks-tech-graph). Total library: 43.
- Decision: demo target ships inside the package (tests import it; one image serves every role).
- Decision: no Redis service in Compose (unused; DB-backed queue). Demo stack is dev-mode with
  private targets on and ports bound to 127.0.0.1; production refuses both.
- Decision: demo ownership uses the well-known file with a fixed public token (hostname
  `demo-target` is not loopback).
- Bugs: SIGTERM deadlock in demo target (fixed, verified live); sandbox HTTP proxy env broke
  urllib/httpx calls to 127.0.0.1 (scripts/tests use ProxyHandler({})/trust_env=False).
- Verified live: wheel install in clean venv (db upgrade, API /healthz, /ui/login), full chain
  seed -> API -> worker -> scan of demo target (succeeded, F, 28 findings) on SQLite.
- Not run: Docker/Compose, PostgreSQL, Python 3.11/3.13, pip-audit, axe/browser.
- Result: 330 passed, coverage 97.17%, ruff + format + mypy strict clean.

## 2026-12-21 — Publish
- Repo created via browser (apicall has no repo_create), pushed over git; version bumped to 1.0.0; CHANGELOG dated.
- CI first run: Docker/Compose smoke failed (worker unhealthy: inherited API HEALTHCHECK). Fixed (6a89c24), all 8 checks green incl. 3.11/3.13, pip-audit, PostgreSQL Compose.
- About topics set, release v1.0.0 created. Profile README featured entry NOT added (needs Mamad's OK).
