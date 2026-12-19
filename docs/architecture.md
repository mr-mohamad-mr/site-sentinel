# Architecture (stage 1)

```
targets.service ──verify──> verification.service ──> DNS TXT | well-known file | local dev
      │ require_verified (enqueue + execute)
      ▼
scanning.ScanService ──> engine.CheckRunner ──> checks.* (registry plugins)
                               │                    │
                               ▼                    ▼
                        engine.ScanContext ──> engine.PoliteClient ──> netguard (SSRF)
                               │                    └─ TokenBucket + Semaphore + size cap
                               └──> engine.tls.SocketTlsProbe (handshakes only)
      ▼
db.models (Project, Target, Scan, Finding) ── Alembic migrations
```

Layers only depend downward: `api` → `scanning`/`targets` → `engine`/`checks` → `domain`.
Checks are passive: GET/HEAD/OPTIONS only, through `PoliteClient`, never state-changing payloads.
