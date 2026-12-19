from __future__ import annotations

import httpx

from site_sentinel import __version__
from site_sentinel.api.app import app


async def test_health_and_check_catalogue() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        health = await client.get("/healthz")
        checks = await client.get("/api/v1/checks")
        openapi = await client.get("/openapi.json")
    assert health.status_code == 200
    assert health.json()["version"] == __version__
    ids = [c["id"] for c in checks.json()]
    assert "headers.csp" in ids
    assert ids == sorted(ids)
    assert openapi.json()["info"]["title"] == "SiteSentinel"
