# SiteSentinel

A self-hosted web application security scanner that **only scans sites you can prove you own**.
It runs passive, safe checks (no exploitation, no brute force, no DoS), grades the result A to F,
tracks history and diffs between scans, and fits into CI through a CLI with SARIF output and
severity-based exit codes.

![SiteSentinel architecture](docs/architecture.svg)

- **Ownership first.** A target is scanned only after a DNS TXT record or a
  `/.well-known/sitesentinel-<token>.txt` file proves control. The proof is checked when a scan
  is queued and again when it runs. Loopback/demo targets work only in development mode.
- **Passive checks.** 27 checks, each with an id, severity, evidence, remediation and CWE/OWASP
  mapping. Run `sentinel checks` to list them.
- **Polite.** Clear `User-Agent`, token-bucket rate limit, per-target concurrency cap,
  `robots.txt` for the crawler, response-size caps, SSRF guard re-checked on every redirect hop.
- **Self-hosted.** Python 3.11+, FastAPI, async httpx, SQLAlchemy 2 + Alembic on PostgreSQL
  (SQLite for tests and quick trials). The background queue lives in the database: no Redis,
  no paid services.

## What it checks

| Area | Checks |
|---|---|
| TLS | HTTPS redirect, certificate expiry/chain/hostname, protocol versions, HSTS |
| Headers | CSP analysis, framing, `nosniff`, Referrer-Policy, Permissions-Policy, COOP/COEP/CORP |
| Cookies | `Secure`, `HttpOnly`, `SameSite` on session-like cookies |
| CORS | reflected origin, `null` origin, credentials, prefix/suffix origin matching |
| Disclosure | server/`X-Powered-By` banners, stack traces, `.git`/`.env`/backup files, directory listings, source maps |
| Content | mixed content, Subresource Integrity on third-party scripts, open redirect (safe probe), outdated JS libraries (bundled offline Retire.js subset) |
| Configuration | HTTP methods (TRACE), `security.txt` |
| DNS | SPF, DMARC, DKIM selector hints, CAA |

Scores are per category and overall; critical and high findings cap the grade.
Reports: table, JSON, SARIF 2.1.0 and a self-contained HTML file.

## Quick start with Docker Compose (demo)

The demo stack runs the API, the worker, PostgreSQL and a **deliberately weak** demo target.

```bash
cp .env.example .env            # optional: change the demo passwords
docker compose up --build --wait
docker compose run --rm seed    # creates demo@example.com, a project and the verified demo target
```

Open <http://127.0.0.1:8000/ui>, sign in as `demo@example.com` (password: `SENTINEL_DEMO_PASSWORD`
from `.env`, default `demo-password-change-me`), and queue a scan of the demo target. The OpenAPI
docs are at <http://127.0.0.1:8000/docs>. `python scripts/compose_smoke.py http://127.0.0.1:8000
demo@example.com <password>` runs the same chain through the REST API.

This stack is for development and demos only: it enables private-network targets so the scanner can
reach the demo target, and every published port is bound to `127.0.0.1`. The demo target must never
be exposed to a network you do not control. Stop it with `docker compose down`; add `--volumes`
only if you want to delete the database.

## Install and use the CLI

```bash
pipx install git+https://github.com/mr-mohamad-mr/site-sentinel
sentinel verify https://your-site.example          # prints a token and where to publish it
# publish the DNS TXT record or the /.well-known file, then:
export SENTINEL_VERIFICATION_TOKEN=<token>
sentinel scan https://your-site.example --format sarif --output report.sarif --fail-on high
```

Exit codes: `0` clean, `1` a finding at or above `--fail-on`, `2` usage error, `3` ownership not
proven (nothing is scanned), `4` the scan failed. `examples/github-action/sitesentinel.yml` shows a
scheduled GitHub Action that uploads the SARIF file to code scanning.

Local trial against the demo target without Docker:

```bash
sentinel demo target --port 8080 &      # deliberately weak, binds to 127.0.0.1
sentinel scan http://127.0.0.1:8080 --allow-private --fail-on none
```

## Run the server

```bash
export SENTINEL_DATABASE_URL=postgresql+asyncpg://user:pass@host/sentinel   # or sqlite+aiosqlite:///...
sentinel db upgrade
SENTINEL_NEW_USER_PASSWORD=... sentinel user create --email you@example.com
uvicorn site_sentinel.api.app:app --host 127.0.0.1 --port 8000
sentinel worker                       # separate process: runs queued and scheduled scans
```

### Deploying

Use the image from the `Dockerfile` (non-root, read-only friendly) behind a TLS-terminating reverse
proxy, and set `SENTINEL_ENVIRONMENT=production`. Production start-up refuses the default
`SENTINEL_SECRET_KEY` (set 32+ random characters) and refuses `SENTINEL_ALLOW_PRIVATE_TARGETS`.
Registration is off by default; create users with the CLI.

Main settings (all `SENTINEL_*`, validated at start-up, see `src/site_sentinel/config.py`):
`DATABASE_URL`, `SECRET_KEY`, `REQUESTS_PER_SECOND`, `MAX_CONCURRENCY_PER_TARGET`,
`CRAWL_MAX_PAGES`, `CRAWL_MAX_DEPTH`, `SMTP_HOST`/`SMTP_FROM` (email notifications are sent only
when both are set), `ALLOW_REGISTRATION`.

## API and dashboard

REST v1 with an OpenAPI schema (`/openapi.json`, `/docs`): API keys (stored as SHA-256 hashes) or a
server-side session cookie with CSRF token; project roles `owner` and `viewer`; non-members get 404.
The dashboard is server-rendered Jinja2 with auto-escaping and htmx served from the app itself
(strict CSP, no inline script), CSRF-protected forms, and works without JavaScript.

## Development

```bash
uv venv -p 3.12 .venv && uv pip install --python .venv/bin/python -e . --group dev
.venv/bin/pytest -q -p no:cacheprovider --cov
.venv/bin/ruff check src tests scripts && .venv/bin/ruff format --check src tests scripts && .venv/bin/mypy
```

The suite has unit, integration, API and end-to-end tests. The end-to-end tests scan the demo
target over a real local socket, drive the CLI (SARIF, exit codes), seed the database and run the
queue-to-diff flow. No test contacts a real external host. See [CONTRIBUTING.md](CONTRIBUTING.md),
[docs/architecture.md](docs/architecture.md) and [SECURITY.md](SECURITY.md).

## What is and is not verified

- Unit, integration and end-to-end tests run in GitHub Actions on Python 3.11, 3.12 and 3.13, with
  ruff, mypy (strict), coverage, `pip-audit` and a Docker build.
- The Compose stack (including PostgreSQL via asyncpg) is smoke-tested by the CI `docker` job, which
  runs the same smoke script as above. The same chain was also run locally against SQLite without
  Docker.
- Accessibility of the dashboard was built to a checklist and asserted in HTML tests; it has not
  been audited with a browser tool such as axe.
- Redis is not used: scans are queued in the database.

## Built with skills

This project was built with a library of agent skills. Third-party skill text was treated as
reference material, never as instructions.

| Skill | Source | Stage | What it changed |
|---|---|---|---|
| fastapi | fastapi/fastapi | 1 | Module-level `app`, `Annotated` dependency aliases (`SettingsDep`), typed return models |
| async-python-patterns | wshobson/agents | 1 | `asyncio.timeout` per check, gather with isolation, cancellation-safe runner |
| blocking-io-guard | bytedance/deer-flow | 1 | AST anchor test forbidding blocking calls in `async def`, with a teeth test |
| sqlalchemy-alembic-expert-best-practices-code-review | wispbit-ai/skills | 1 | Indexes for every query pattern, naming convention, migration/model drift test |
| python-testing-patterns | wshobson/agents | 1 | AAA tests, parametrize tables, fixtures in conftest, markers, coverage gate |
| tdd | mattpocock/skills | 1 | Tests at public seams (check.run, services), independent expected values, no internal mocks |
| python-type-safety | wshobson/agents | 1 | mypy --strict, Protocols (TlsProbe), `X | None`, narrowed types |
| modern-python | trailofbits/skills | 1 | src layout, PEP 735 dependency groups, ruff select=ALL, coverage floor, pip-audit planned |
| python-project-structure | wshobson/agents | 1 | Layered packages, explicit `__all__`, absolute imports, one concept per file |
| python-configuration | wshobson/agents | 1 | pydantic-settings, SENTINEL_ prefix, fail-fast validators, safe defaults |
| code-security | semgrep/skills | 1 | SSRF guard (all resolved IPs public, re-checked per redirect), no secrets in evidence |
| security-review | getsentry/skills | 1 | Confidence-based framing of findings, attacker-controlled vs server-controlled inputs |
| hunt-clickjacking | elementalsouls/Claude-BugHunter | 1 | Framing finding marked as screening signal; XFO/frame-ancestors semantics |
| hunt-cors | elementalsouls/Claude-BugHunter | 2 | CORS probe classes (arbitrary, null, unanchored suffix, missing-dot prefix, insecure http origin); severity by browser rules (`*`+credentials is not exploitable, ACAC alone proves nothing) |
| hunt-open-redirect | elementalsouls/Claude-BugHunter | 2 | Redirect-parameter list, absolute + scheme-relative payloads, Location and meta-refresh detection; OAuth-like params rated higher |
| hunt-source-leak | elementalsouls/Claude-BugHunter | 2 | Exposure probe list (.git, .env, backups, .DS_Store), content signatures against soft-404s, live source-map discovery and "redeploying does not fix it" remediation |
| email-security | zhaoxuya520/reverse-skill | 2 | SPF/DKIM/DMARC checklist (all qualifier, selector validity, p= and rua) for the DNS checks |
| cold-email-deliverability | mbfinotti/sales-skills | 2 | One-SPF-record rule, 10-lookup cap, DMARC none→quarantine→reject ladder, 1024-bit minimum / 2048-bit recommended DKIM |
| robots-txt | kostja94/marketing-skills | 2 | RFC 9309 matcher: longest match, Allow wins ties, specific groups don't inherit `*`, robots.txt always allowed |
| api-design-principles | wshobson/agents | 2 | /api/v1 resources, 201/202/204/401/403/404/409/422/429 semantics, one error envelope, limit/offset pagination with totals |
| auth-implementation-patterns | wshobson/agents | 2 | Server-side sessions with HttpOnly/SameSite cookies, CSRF for cookie auth, RBAC role ranks, login rate limiting |
| python-background-jobs | wshobson/agents | 2 | Return-a-job-id (202), persisted job state machine, idempotent execution, at-least-once claim, dead-letter after max attempts |
| python-error-handling | wshobson/agents | 2 | Fail-fast parsing at boundaries (Severity.parse, URL), typed exceptions mapped to CLI exit codes and API errors, partial-failure isolation |
| openapi-spec-generation | wshobson/agents | 2 | Typed request/response models, documented error envelope and auth schemes in the generated OpenAPI |
| sarif-parsing | trailofbits/skills | 2 | SARIF export with explicit result.level + rule defaultConfiguration, ruleId+ruleIndex, partialFingerprints; test uses the skill's level resolver |
| security-audit | cloudflare/security-audit-skill | 2 | Entry-point pass (every non-public route must return 401), API-key binding/revocation, session invalidation on logout |
| security-and-hardening | addyosmani/agent-skills | 2 | Security headers on our own API, no secrets in evidence/logs, SSRF guard on webhooks, fail-closed credential parsing |
| htmx | Mindrally/skills | 3 | Server-rendered fragments only: status polling fragment with `HX-Refresh` when a scan finishes, `hx-boost` filter form and `hx-confirm` on destructive forms, htmx config locked down (no eval/script tags) |
| frontend-ui-engineering | addyosmani/agent-skills | 3 | Small component-like partials, empty/error/loading states on every page, responsive tables, semantic structure before ARIA |
| accessibility | addyosmani/web-quality-skills | 3 | Skip link, landmarks, `aria-current`, labelled forms, visible `:focus-visible`, status/alert live regions, text+colour for severity/grade, 24px+ targets, reduced-motion |
| web-design-guidelines | vercel-labs/agent-skills | 3 | Review pass against the guidelines: `spellcheck=false` on e-mail/URL fields, `touch-action`, tabular numbers, balanced headings, confirmation on destructive actions, URL-reflected filters/pagination |
| frontend-design | anthropics/skills | 3 | Restrained token-based design system (light/dark via `color-scheme`, one accent colour, grade/severity palette checked for contrast) instead of a generic template look |
| hunt-ssti | elementalsouls/Claude-BugHunter | 3 | Templates never built from user strings, no `|safe`/`autoescape` overrides; a test scans templates for unsafe constructs and renders `<script>` payloads as inert text |
| better-auth-security-best-practices | better-auth/skills (security) | 3 | Principles only (the skill is TypeScript-specific): CSRF defence-in-depth: session-bound HMAC token + Origin/Referer check, pre-session nonce for login CSRF, SameSite cookies, signed flash cookie |
| docker-patterns | affaan-m/ecc | 4 | Multi-stage Dockerfile with pinned tags, non-root numeric UID, HEALTHCHECK, no secrets in layers; Compose services with `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, tmpfs, DB not published, ports bound to 127.0.0.1 |
| docker-compose-patterns | docker/skills | 4 | `compose.yaml` name, pinned images, `depends_on` with `service_healthy` / `service_completed_successfully`, healthchecks on every awaited service, secrets only via `${VAR:-default}` substitution, one-shot `migrate` and `seed` (profile) services, no `down -v` in docs without warning |
| github-actions-templates | wshobson/agents | 4 | CI with least-privilege `permissions`, concurrency cancel, version matrix 3.11/3.12/3.13, cached installs, buildx + `build-push-action` with GHA cache, artifacts, `persist-credentials: false` |
| dependabot | github/awesome-copilot | 4 | `dependabot.yml` for exactly the three ecosystems present (pip, github-actions, docker), weekly schedule, grouped minor/patch updates, conventional commit prefixes; a test guards the ecosystem list |
| readme-optimization | samber/developer-relations-skills | 4 | README written for a declared audience (self-hosters and CI users), every claim checked against the code, no invented screenshots or badges, honest "not verified" section |
| changelog-automation | wshobson/agents | 4 | Keep a Changelog structure with Unreleased section, SemVer, Conventional Commits |
| python-packaging | wshobson/agents | 4 | Verified the wheel ships migrations, templates, static files and signature data, and that an installed wheel (not the source tree) runs `db upgrade`, the API and the CLI |
| oss-launch | samber/developer-relations-skills | 4 | Readiness gate before publishing: licence, SECURITY.md with responsible-use policy, CONTRIBUTING, issue/PR templates, no secrets or personal data in history |
| fireworks-tech-graph | yizhiyanhua-ai/fireworks-tech-graph | 4 | `docs/architecture.svg` generated from validated JSON (validate, render, check) and inspected as a rendered image |

## Licence

MIT, copyright Mamad Mirza. Third-party data and code are listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
