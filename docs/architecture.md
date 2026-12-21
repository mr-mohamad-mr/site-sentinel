# Architecture

![SiteSentinel architecture](architecture.svg)


```
REST v1 (FastAPI) ── auth: API key | session cookie + CSRF ── RBAC owner/viewer per project
   │ queue scan (202)                         CLI `sentinel scan|verify|worker|user|db`
   ▼                                              │ verify, then scan (no DB needed)
DB queue (scans.status=queued, lease) ◄── worker.Worker (claim, stale-lease recovery, scheduler)
   │                                              │
   ▼                                              ▼
scanning.ScanService ──► engine.execute.run_scan ──► engine.CheckRunner ──► checks.* (27)
   │  persist findings + fingerprints + score          │
   │  diff vs previous scan ──► notify.Notifier         ▼
   │  (signed webhook, SMTP when configured)     engine.ScanContext
   ▼                                              ├─ PoliteClient (UA, token bucket, per-target
reporting: JSON | SARIF 2.1.0 | HTML | table      │  semaphore, size cap, SSRF re-check per hop,
scoring: A-F per category + overall (caps)        │  partial reads for probes, no env proxies)
                                                  ├─ Crawler (same-origin, depth/page caps,
                                                  │  RFC 9309 robots.txt, skips logout/delete)
                                                  ├─ DnsResolver (SPF/DMARC/DKIM/CAA)
                                                  └─ TlsProbe (handshakes only)
```

Layers depend downward only: `api`/`cli`/`worker` → `scanning` → `engine` + `checks` → `domain`.

## Ethics guarantees

* A target is scanned only after an ownership proof (DNS TXT, well-known file, or loopback in
  development). The proof is checked when a scan is queued **and** again when it runs; the CLI
  re-verifies before every scan.
* Checks are passive: GET/HEAD/OPTIONS/TRACE only (TRACE is a safe method that changes nothing),
  bounded exposure probes with content signatures, no payloads that change state, no brute force.
* Attacker-controlled origins and redirect payloads use the reserved `.invalid` TLD and are only
  *sent* as header/parameter values; they are never contacted.
* The crawler obeys robots.txt for every page after the landing page. Fixed exposure probes
  (about 20 well-known paths) run because the owner proved ownership.

## Data model

`projects` ─< `project_members` >─ `users` ─< `api_keys`, `auth_sessions`
`projects` ─< `targets` ─< `scans` ─< `findings`; `projects` ─< `notification_channels`
Migrations: `0001` (core), `0002` (auth, RBAC, scheduling, scoring, queue leases, fingerprints).

## Demo and packaging

`site_sentinel.demo.target` is a deliberately weak stdlib HTTP server (never expose it);
`sentinel demo seed` creates the demo user/project/target and proves ownership through the
well-known file the demo target serves for a fixed public token. `Dockerfile` builds one image used
as api, worker, migrate, seed and demo-target; `compose.yaml` wires them with PostgreSQL.
