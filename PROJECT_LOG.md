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
