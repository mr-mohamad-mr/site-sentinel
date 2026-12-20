"""REST v1 end to end over ASGI: auth, CSRF, RBAC, targets, scans, reports."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from dataclasses import dataclass

import httpx
import pytest
import respx
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from site_sentinel.api.app import create_app
from site_sentinel.api.deps import AppServices
from site_sentinel.auth.service import AuthService
from site_sentinel.config import Settings
from site_sentinel.engine.dns import StaticDnsResolver
from site_sentinel.engine.http import PoliteClient
from site_sentinel.scanning import ScanService
from site_sentinel.verification import well_known_path
from site_sentinel.worker import Worker
from tests.conftest import FakeTlsProbe, public_resolver

pytestmark = pytest.mark.integration
Sessions = async_sessionmaker[AsyncSession]
PASSWORD = "correct horse battery staple"
PUBLIC_PATHS = {"/healthz", "/api/v1/checks", "/api/v1/auth/login", "/api/v1/auth/register"}


@dataclass
class Api:
    http: httpx.AsyncClient
    app_services: AppServices
    sessions: Sessions
    settings: Settings

    async def user(self, email: str) -> None:
        async with self.sessions() as session, session.begin():
            await AuthService(session, self.settings).create_user(email, PASSWORD)

    async def login(self, email: str) -> dict[str, str]:
        response = await self.http.post(
            "/api/v1/auth/login", json={"email": email, "password": PASSWORD}
        )
        assert response.status_code == 200, response.text
        return {"X-CSRF-Token": response.json()["csrf_token"]}

    async def api_key(self, email: str) -> dict[str, str]:
        csrf = await self.login(email)
        created = await self.http.post("/api/v1/api-keys", json={"name": "ci"}, headers=csrf)
        assert created.status_code == 201, created.text
        self.http.cookies.clear()
        return {"X-API-Key": created.json()["key"]}


@pytest.fixture
async def api(session_factory: Sessions, settings: Settings) -> AsyncIterator[Api]:
    api_settings = settings.model_copy(update={"session_cookie_secure": False})

    async def no_txt(_name: str) -> list[str]:
        return []

    services = AppServices(
        settings=api_settings,
        sessions=session_factory,
        client_factory=lambda s: PoliteClient(s, resolver=public_resolver),
        txt_lookup=no_txt,
    )
    transport = httpx.ASGITransport(app=create_app(services))
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
        yield Api(http, services, session_factory, api_settings)


async def test_public_endpoints_and_security_headers(api: Api) -> None:
    health = await api.http.get("/healthz")
    assert health.status_code == 200
    assert health.json()["environment"] == "test"
    checks = (await api.http.get("/api/v1/checks")).json()
    assert len(checks) >= 27
    assert [c["id"] for c in checks] == sorted(c["id"] for c in checks)
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    api_resp = await api.http.get("/api/v1/checks")
    assert api_resp.headers["cache-control"] == "no-store"
    assert "frame-ancestors 'none'" in api_resp.headers["content-security-policy"]
    openapi = (await api.http.get("/openapi.json")).json()
    assert "/api/v1/targets/{target_id}/scans" in openapi["paths"]
    schemes = openapi["components"]["securitySchemes"]
    assert {s["type"] for s in schemes.values()} == {"apiKey", "http"}
    unauthorized = openapi["paths"]["/api/v1/scans/{scan_id}"]["get"]["responses"]["401"]
    assert unauthorized["content"]["application/json"]["schema"]["$ref"].endswith("ErrorEnvelope")


async def test_every_non_public_route_requires_authentication(api: Api) -> None:
    """Entry-point pass: authentication is the default, public routes are an explicit list."""
    # The OpenAPI document lists every routed operation (including included routers).
    paths = (await api.http.get("/openapi.json")).json()["paths"]
    checked = 0
    for raw_path, operations in paths.items():
        if raw_path in PUBLIC_PATHS:
            continue
        path = re.sub(r"\{[a-z_]+\}", "1", raw_path)
        for method in operations:
            response = await api.http.request(method.upper(), path, json={})
            assert response.status_code == 401, f"{method} {path} -> {response.status_code}"
            assert response.json()["error"]["code"] == "not_authenticated"
            checked += 1
    assert checked >= 20


async def test_login_errors_throttle_and_logout(api: Api) -> None:
    await api.user("alice@example.com")
    bad = {"email": "alice@example.com", "password": "wrong password!!"}
    for _ in range(api.settings.login_attempts_per_minute):
        response = await api.http.post("/api/v1/auth/login", json=bad)
        assert response.status_code == 401
        assert response.json() == {
            "error": {"code": "invalid_credentials", "message": "e-mail or password is incorrect"}
        }
    throttled = await api.http.post("/api/v1/auth/login", json=bad)
    assert throttled.status_code == 429
    assert int(throttled.headers["retry-after"]) > 0

    await api.user("bob@example.com")
    unknown = await api.http.post(
        "/api/v1/auth/login", json={"email": "nobody@example.com", "password": PASSWORD}
    )
    assert unknown.status_code == 401  # same answer as a wrong password

    csrf = await api.login("bob@example.com")
    me = await api.http.get("/api/v1/auth/me")
    assert me.json()["authenticated_via"] == "session"
    cookie = api.http.cookies.get("sentinel_session")
    assert cookie
    no_csrf = await api.http.post("/api/v1/auth/logout")
    assert no_csrf.status_code == 403
    assert no_csrf.json()["error"]["code"] == "csrf_failed"
    assert (await api.http.post("/api/v1/auth/logout", headers=csrf)).status_code == 204
    # The old cookie is dead server-side, even if a client replays it.
    api.http.cookies.set("sentinel_session", cookie)
    assert (await api.http.get("/api/v1/auth/me")).status_code == 401


async def test_registration_is_off_by_default(api: Api) -> None:
    response = await api.http.post(
        "/api/v1/auth/register", json={"email": "new@example.com", "password": PASSWORD}
    )
    assert response.status_code == 403
    api.app_services.settings = api.settings.model_copy(update={"allow_registration": True})
    created = await api.http.post(
        "/api/v1/auth/register", json={"email": "new@example.com", "password": PASSWORD}
    )
    assert created.status_code == 201
    again = await api.http.post(
        "/api/v1/auth/register", json={"email": "NEW@example.com", "password": PASSWORD}
    )
    assert again.status_code == 409
    weak = await api.http.post(
        "/api/v1/auth/register", json={"email": "w@example.com", "password": "short"}
    )
    assert weak.status_code == 422


async def test_api_keys_lifecycle(api: Api) -> None:
    await api.user("ci@example.com")
    headers = await api.api_key("ci@example.com")
    me = await api.http.get("/api/v1/auth/me", headers=headers)
    assert me.json()["authenticated_via"] == "api_key"
    bearer = {"Authorization": f"Bearer {headers['X-API-Key']}"}
    assert (await api.http.get("/api/v1/auth/me", headers=bearer)).status_code == 200
    keys = (await api.http.get("/api/v1/api-keys", headers=headers)).json()
    assert len(keys) == 1
    assert "key" not in keys[0]
    assert keys[0]["last_used_at"] is not None
    # API-key calls are not cookie-based, so no CSRF token is needed.
    assert (
        await api.http.delete(f"/api/v1/api-keys/{keys[0]['id']}", headers=headers)
    ).status_code == 204
    revoked = await api.http.get("/api/v1/auth/me", headers=headers)
    assert revoked.status_code == 401
    assert revoked.json()["error"]["code"] == "invalid_credentials"
    garbage = await api.http.get("/api/v1/auth/me", headers={"X-API-Key": "ss_nothere_x"})
    assert garbage.status_code == 401


@dataclass
class Story:
    owner: dict[str, str]
    viewer: dict[str, str]
    pid: int
    tid: int


async def _verified_project_story(api: Api) -> Story:
    """Owner creates a project and target; viewer/stranger see what RBAC allows; owner proves
    ownership (a wrong proof first). Must run under respx.mock."""
    await api.user("owner@example.com")
    await api.user("viewer@example.com")
    await api.user("stranger@example.com")
    owner = await api.api_key("owner@example.com")
    viewer = await api.api_key("viewer@example.com")
    stranger = await api.api_key("stranger@example.com")

    project = await api.http.post("/api/v1/projects", json={"name": "Demo"}, headers=owner)
    assert project.status_code == 201
    pid = project.json()["id"]
    dup = await api.http.post("/api/v1/projects", json={"name": "Demo"}, headers=owner)
    assert dup.status_code == 409
    member = await api.http.put(
        f"/api/v1/projects/{pid}/members",
        json={"email": "viewer@example.com", "role": "viewer"},
        headers=owner,
    )
    assert member.json()["role"] == "viewer"

    created = await api.http.post(
        f"/api/v1/projects/{pid}/targets", json={"url": "https://example.com/x"}, headers=owner
    )
    assert created.status_code == 201
    target = created.json()
    tid = target["id"]
    token = target["verification"]["file_content"]
    assert target["verification"]["file_url"] == f"https://example.com{well_known_path(token)}"

    # Viewer: can read (without verification secrets), cannot write.
    seen = await api.http.get(f"/api/v1/targets/{tid}", headers=viewer)
    assert seen.status_code == 200
    assert seen.json()["verification"] is None
    forbidden = await api.http.post(f"/api/v1/targets/{tid}/scans", headers=viewer)
    assert forbidden.status_code == 403
    # Stranger: everything looks absent (no existence oracle).
    for path in (f"/api/v1/projects/{pid}", f"/api/v1/targets/{tid}"):
        assert (await api.http.get(path, headers=stranger)).status_code == 404

    unverified = await api.http.post(f"/api/v1/targets/{tid}/scans", headers=owner)
    assert unverified.status_code == 409
    assert unverified.json()["error"]["code"] == "target_not_verified"

    proof = respx.get(f"https://example.com{well_known_path(token)}")
    proof.respond(200, text="wrong")
    failed = await api.http.post(
        f"/api/v1/targets/{tid}/verify", json={"method": "well_known_file"}, headers=owner
    )
    assert failed.status_code == 422
    proof.respond(200, text=token)
    verified = await api.http.post(
        f"/api/v1/targets/{tid}/verify", json={"method": "well_known_file"}, headers=owner
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["verified"] is True

    return Story(owner=owner, viewer=viewer, pid=pid, tid=tid)


@respx.mock
async def test_rbac_and_ownership_verification(api: Api) -> None:
    story = await _verified_project_story(api)
    target = await api.http.get(f"/api/v1/targets/{story.tid}", headers=story.viewer)
    assert target.json()["verification_method"] == "well_known_file"


@respx.mock
async def test_scan_results_history_and_reports(api: Api, tls_probe: FakeTlsProbe) -> None:
    story = await _verified_project_story(api)
    owner, viewer, tid = story.owner, story.viewer, story.tid
    queued = await api.http.post(f"/api/v1/targets/{tid}/scans", headers=owner)
    assert queued.status_code == 202
    scan_id = queued.json()["id"]
    assert queued.json()["status"] == "queued"
    busy = await api.http.post(f"/api/v1/targets/{tid}/scans", headers=owner)
    assert busy.json()["error"]["code"] == "scan_in_progress"

    respx.get("https://example.com/").respond(
        200, headers={"Content-Type": "text/html", "Server": "nginx/1.2.3"}, text="<p>hi</p>"
    )
    respx.route(host="example.com").respond(404)
    service = ScanService(
        api.sessions,
        api.settings,
        client_factory=lambda s: PoliteClient(s, resolver=public_resolver),
        tls_probe_factory=lambda _s: tls_probe,
        dns_factory=lambda _s: StaticDnsResolver(),
    )
    stats = await Worker(api.sessions, api.settings, service, worker_id="w1").run_once()
    assert stats.executed == 1

    scan = (await api.http.get(f"/api/v1/scans/{scan_id}", headers=viewer)).json()
    assert scan["status"] == "succeeded"
    assert scan["grade"] in {"A", "B", "C", "D", "F"}
    findings = (await api.http.get(f"/api/v1/scans/{scan_id}/findings", headers=viewer)).json()
    assert findings["total"] == len(findings["items"]) > 0
    ranks = ["critical", "high", "medium", "low", "info"]
    severities = [ranks.index(f["severity"]) for f in findings["items"]]
    assert severities == sorted(severities)
    banners = await api.http.get(
        f"/api/v1/scans/{scan_id}/findings",
        params={"category": "disclosure", "severity": "low"},
        headers=viewer,
    )
    assert [f["check_id"] for f in banners.json()["items"]] == ["disclosure.banners"]

    history = (await api.http.get(f"/api/v1/targets/{tid}/scans", headers=viewer)).json()
    assert history["total"] == 1
    diff = (await api.http.get(f"/api/v1/scans/{scan_id}/diff", headers=viewer)).json()
    assert diff["base_scan_id"] is None
    assert len(diff["new"]) == findings["total"]

    sarif = await api.http.get(f"/api/v1/scans/{scan_id}/report?format=sarif", headers=viewer)
    assert sarif.headers["content-type"].startswith("application/sarif+json")
    assert sarif.json()["version"] == "2.1.0"
    html = await api.http.get(f"/api/v1/scans/{scan_id}/report?format=html", headers=viewer)
    assert html.headers["content-security-policy"].startswith("default-src 'none'")
    assert "SiteSentinel report" in html.text
    as_json = await api.http.get(f"/api/v1/scans/{scan_id}/report", headers=viewer)
    assert as_json.json()["scan_id"] == scan_id
    bad_format = await api.http.get(f"/api/v1/scans/{scan_id}/report?format=pdf", headers=viewer)
    assert bad_format.status_code == 422
    assert bad_format.json()["error"]["details"][0]["field"] == "query.format"

    # Schedule, revoke and delete stay owner-only.
    scheduled = await api.http.patch(
        f"/api/v1/targets/{tid}", json={"scan_interval_hours": 24}, headers=owner
    )
    assert scheduled.json()["next_scan_at"] is not None
    revoked = await api.http.post(f"/api/v1/targets/{tid}/revoke", headers=owner)
    assert revoked.json()["verified"] is False
    assert (await api.http.delete(f"/api/v1/targets/{tid}", headers=viewer)).status_code == 403
    assert (await api.http.delete(f"/api/v1/targets/{tid}", headers=owner)).status_code == 204
    assert (await api.http.get(f"/api/v1/scans/{scan_id}", headers=owner)).status_code == 404


async def test_members_notifications_and_validation(api: Api) -> None:
    await api.user("o@example.com")
    await api.user("v@example.com")
    owner = await api.api_key("o@example.com")
    pid = (await api.http.post("/api/v1/projects", json={"name": "P"}, headers=owner)).json()["id"]
    listed = (await api.http.get("/api/v1/projects", headers=owner)).json()
    assert listed["total"] == 1
    assert listed["items"][0]["role"] == "owner"

    me_id = (await api.http.get("/api/v1/auth/me", headers=owner)).json()["user"]["id"]
    last = await api.http.put(
        f"/api/v1/projects/{pid}/members",
        json={"email": "o@example.com", "role": "viewer"},
        headers=owner,
    )
    assert last.status_code == 409
    assert last.json()["error"]["code"] == "last_owner"
    removing_self = await api.http.delete(f"/api/v1/projects/{pid}/members/{me_id}", headers=owner)
    assert removing_self.status_code == 409
    missing_user = await api.http.put(
        f"/api/v1/projects/{pid}/members",
        json={"email": "ghost@example.com", "role": "viewer"},
        headers=owner,
    )
    assert missing_user.status_code == 404
    added = await api.http.put(
        f"/api/v1/projects/{pid}/members",
        json={"email": "v@example.com", "role": "viewer"},
        headers=owner,
    )
    vid = added.json()["user_id"]
    members = (await api.http.get(f"/api/v1/projects/{pid}/members", headers=owner)).json()
    assert [m["email"] for m in members] == ["o@example.com", "v@example.com"]
    assert (
        await api.http.delete(f"/api/v1/projects/{pid}/members/{vid}", headers=owner)
    ).status_code == 204
    assert (
        await api.http.delete(f"/api/v1/projects/{pid}/members/{vid}", headers=owner)
    ).status_code == 404

    hook = await api.http.post(
        f"/api/v1/projects/{pid}/notifications",
        json={
            "kind": "webhook",
            "destination": "https://hooks.example.com/x",
            "min_severity": "high",
        },
        headers=owner,
    )
    assert hook.status_code == 201
    assert len(hook.json()["secret"]) > 30
    email = await api.http.post(
        f"/api/v1/projects/{pid}/notifications",
        json={"kind": "email", "destination": "Sec@Example.com"},
        headers=owner,
    )
    assert email.json()["destination"] == "sec@example.com"
    assert email.json()["secret"] is None
    for bad in (
        {"kind": "webhook", "destination": "ftp://x.example.com"},
        {"kind": "webhook", "destination": "https://user:pw@x.example.com"},
        {"kind": "email", "destination": "not-an-email"},
    ):
        response = await api.http.post(
            f"/api/v1/projects/{pid}/notifications", json=bad, headers=owner
        )
        assert response.status_code == 422, bad
    channels = (await api.http.get(f"/api/v1/projects/{pid}/notifications", headers=owner)).json()
    assert len(channels) == 2
    assert all("secret" not in c for c in channels)
    gone = await api.http.delete(
        f"/api/v1/projects/{pid}/notifications/{channels[0]['id']}", headers=owner
    )
    assert gone.status_code == 204
    assert (
        await api.http.delete(f"/api/v1/projects/{pid}/notifications/999", headers=owner)
    ).status_code == 404

    bad_url = await api.http.post(
        f"/api/v1/projects/{pid}/targets", json={"url": "ftp://example.com"}, headers=owner
    )
    assert bad_url.json()["error"]["code"] == "invalid_target_url"
    validation = await api.http.post("/api/v1/projects", json={"name": ""}, headers=owner)
    assert validation.status_code == 422
    assert validation.json()["error"]["details"][0]["field"] == "body.name"
    paged = await api.http.get(f"/api/v1/projects/{pid}/targets?limit=500", headers=owner)
    assert paged.status_code == 422
    for host in ("a.example.com", "b.example.com", "c.example.com"):
        await api.http.post(
            f"/api/v1/projects/{pid}/targets", json={"url": f"https://{host}"}, headers=owner
        )
    page = (
        await api.http.get(f"/api/v1/projects/{pid}/targets?limit=2&offset=1", headers=owner)
    ).json()
    assert page["total"] == 3
    assert [t["hostname"] for t in page["items"]] == ["b.example.com", "c.example.com"]
    assert (await api.http.delete(f"/api/v1/projects/{pid}", headers=owner)).status_code == 204
    assert (await api.http.get(f"/api/v1/projects/{pid}", headers=owner)).status_code == 404
