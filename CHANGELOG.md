# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added (heading for 1.0.0, dated when released)
- Ownership-verified scanning (DNS TXT, well-known file, loopback in development).
- 27 passive checks: TLS, security headers, cookies, CORS, information disclosure, mixed content,
  open redirect, HTTP methods, security.txt, DNS email security, SRI, outdated JS libraries.
- Crawler with depth/page limits and RFC 9309 robots.txt handling.
- A-F scoring per category and overall, scan history and diffs, scheduled re-scans.
- DB-backed worker and scheduler; signed webhooks and SMTP notifications (only when configured).
- REST API v1 (API keys and sessions, owner/viewer RBAC), server-rendered dashboard with CSRF
  protection, and the `sentinel` CLI with table/JSON/SARIF/HTML output and CI exit codes.
- Deliberately weak demo target, `sentinel demo seed`, Dockerfile and Docker Compose stack.
- GitHub Actions CI (Python 3.11/3.12/3.13, ruff, mypy, pytest with coverage, pip-audit,
  Docker build and Compose smoke test), Dependabot, issue and PR templates.
