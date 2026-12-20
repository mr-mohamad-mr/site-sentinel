from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from site_sentinel import __version__
from site_sentinel.api.app import app
from site_sentinel.config import get_settings


async def test_module_app_builds_its_services_in_the_lifespan(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SENTINEL_DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path / 'app.db'}")
    get_settings.cache_clear()
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
                health = await c.get("/healthz")
                checks = await c.get("/api/v1/checks")
                openapi = await c.get("/openapi.json")
    finally:
        get_settings.cache_clear()
    assert health.status_code == 200
    assert health.json()["version"] == __version__
    ids = [c["id"] for c in checks.json()]
    assert "headers.csp" in ids
    assert ids == sorted(ids)
    assert openapi.json()["info"]["title"] == "SiteSentinel"
