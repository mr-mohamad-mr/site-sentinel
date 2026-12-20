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
