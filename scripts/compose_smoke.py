"""Smoke-test a running ``docker compose`` demo stack through the public REST API.

Usage (after ``docker compose up --build --wait`` and ``docker compose run --rm seed``)::

    python scripts/compose_smoke.py http://127.0.0.1:8000 demo@example.com "$SENTINEL_DEMO_PASSWORD"

It signs in, creates a throw-away API key, queues a scan of the demo target, waits for the
worker to finish it and asserts that the deliberately weak target scored an F with findings.
Exit code 0 means the whole chain api -> db -> worker -> demo-target works.
"""

from __future__ import annotations

import http.cookiejar
import json
import sys
import time
import urllib.request
from typing import Any

POLL_SECONDS = 120


class Client:
    def __init__(self, base: str) -> None:
        self.base = base.rstrip("/")
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),  # talk to the stack directly, never via a proxy
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )
        self.headers: dict[str, str] = {}

    def call(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:  # noqa: ANN401
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(  # noqa: S310 - the base URL comes from the operator
            self.base + path,
            data=data,
            method=method,
            headers={"Content-Type": "application/json", **self.headers},
        )
        with self.opener.open(request, timeout=20) as response:
            payload = response.read()
        return json.loads(payload) if payload else None


def main(argv: list[str]) -> int:
    base, email, password = argv[1], argv[2], argv[3]
    api = Client(base)
    deadline = time.monotonic() + POLL_SECONDS
    while True:
        try:
            api.call("GET", "/healthz")
            break
        except OSError:
            if time.monotonic() > deadline:
                print("api never became healthy")
                return 1
            time.sleep(2)
    login = api.call("POST", "/api/v1/auth/login", {"email": email, "password": password})
    api.headers["X-CSRF-Token"] = login["csrf_token"]
    key = api.call("POST", "/api/v1/api-keys", {"name": "compose-smoke"})["key"]
    api.headers = {"X-API-Key": key}
    projects = api.call("GET", "/api/v1/projects")["items"]
    project = next(p for p in projects if p["name"] == "Demo project")
    targets = api.call("GET", f"/api/v1/projects/{project['id']}/targets")["items"]
    target = next(t for t in targets if t["verified"])
    scan = api.call("POST", f"/api/v1/targets/{target['id']}/scans")
    print(f"queued scan {scan['id']} for {target['base_url']}")
    while True:
        scan = api.call("GET", f"/api/v1/scans/{scan['id']}")
        if scan["status"] in {"succeeded", "failed"}:
            break
        if time.monotonic() > deadline + POLL_SECONDS:
            print("the worker did not finish the scan in time")
            return 1
        time.sleep(3)
    findings = api.call("GET", f"/api/v1/scans/{scan['id']}/findings")
    print(f"status={scan['status']} grade={scan['grade']} findings={findings['total']}")
    ok = scan["status"] == "succeeded" and scan["grade"] == "F" and findings["total"] > 10  # noqa: PLR2004
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
