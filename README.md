# SiteSentinel

Work in progress (stage 1 of 4). Full README arrives in stage 4.

## Dashboard

Start the API (`python -m uvicorn site_sentinel.api.app:app`), create a user
(`SENTINEL_NEW_USER_PASSWORD=... sentinel user create --email you@example.com`) and open
`/ui`. It is server-rendered (Jinja2 with auto-escaping) with htmx for scan-status polling,
filters and confirmations; everything works without JavaScript. Pages: projects, targets with
ownership-verification instructions, scan history, scan detail (grades per category, diff
against the previous scan, findings with evidence and remediation), project members and
notification channels, and API keys. Mutations are POSTs protected by a session-bound CSRF
token plus a same-origin check; the dashboard sends a strict CSP (no inline script or style).
