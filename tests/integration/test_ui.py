"""Dashboard (server-rendered, htmx) end to end over ASGI: sign-in, CSRF, RBAC, escaping."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from site_sentinel.api.app import create_app
from site_sentinel.api.deps import AppServices
from site_sentinel.auth.service import AuthService
from site_sentinel.config import Settings
from site_sentinel.db.models import (
    Finding,
    NotificationChannel,
    Project,
    ProjectMember,
    Scan,
    Target,
    User,
)
from site_sentinel.domain import Category, Role, ScanStatus, Severity
from site_sentinel.engine.dns import StaticDnsResolver
from site_sentinel.engine.http import PoliteClient
from site_sentinel.scanning import ScanService
from site_sentinel.ui.templating import TEMPLATE_DIR
from site_sentinel.verification import well_known_path
from site_sentinel.worker import Worker
from tests.conftest import FakeTlsProbe, public_resolver

pytestmark = pytest.mark.integration
Sessions = async_sessionmaker[AsyncSession]
PASSWORD = "correct horse battery staple"
CSRF_RE = re.compile(r'name="csrf_token" value="([0-9a-f]+)"')
XSS = "<script>alert(1)</script>"


@dataclass
class Ui:
    http: httpx.AsyncClient
    sessions: Sessions
    settings: Settings
    services: AppServices

    async def user(self, email: str) -> int:
        async with self.sessions() as session, session.begin():
            user = await AuthService(session, self.settings).create_user(email, PASSWORD)
            return user.id

    async def login(self, email: str, password: str = PASSWORD) -> httpx.Response:
        form = await self.http.get("/ui/login")
        token = CSRF_RE.search(form.text)
        assert token is not None
        return await self.http.post(
            "/ui/login", data={"email": email, "password": password, "csrf_token": token.group(1)}
        )

    async def csrf(self) -> str:
        page = await self.http.get("/ui/settings")
        match = CSRF_RE.search(page.text)
        assert match is not None, page.text
        return match.group(1)

    async def post(self, path: str, **data: str) -> httpx.Response:
        return await self.http.post(path, data={**data, "csrf_token": await self.csrf()})


def fresh_client(app_services: AppServices) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=create_app(app_services))
    return httpx.AsyncClient(transport=transport, base_url="http://testserver")


@pytest.fixture
async def ui(session_factory: Sessions, settings: Settings) -> AsyncIterator[Ui]:
    ui_settings = settings.model_copy(update={"session_cookie_secure": False})

    async def no_txt(_name: str) -> list[str]:
        return []

    services = AppServices(
        settings=ui_settings,
        sessions=session_factory,
        client_factory=lambda s: PoliteClient(s, resolver=public_resolver),
        txt_lookup=no_txt,
    )
    async with fresh_client(services) as http:
        yield Ui(http, session_factory, ui_settings, services)


async def _seed_project(ui: Ui, owner_id: int, *, name: str = "Demo") -> tuple[int, int]:
    async with ui.sessions() as session, session.begin():
        project = Project(name=name)
        session.add(project)
        await session.flush()
        session.add(ProjectMember(project_id=project.id, user_id=owner_id, role=Role.OWNER))
        target = Target(
            project_id=project.id,
            base_url="https://example.com",
            hostname="example.com",
            verification_token="tok" * 8,
        )
        session.add(target)
        await session.flush()
        return project.id, target.id


# --------------------------------------------------------------------- sign-in / CSRF
async def test_anonymous_users_are_sent_to_sign_in(ui: Ui) -> None:
    assert (await ui.http.get("/ui")).headers["location"] == "/ui/projects"
    for path in ("/ui/projects", "/ui/settings", "/ui/targets/1", "/ui/scans/1"):
        response = await ui.http.get(path)
        assert response.status_code == 303, path
        assert response.headers["location"] == "/ui/login"
    root = await ui.http.get("/")
    assert root.headers["location"] == "/ui/projects"
    for path in ("/ui/projects", "/ui/logout", "/ui/targets/1/scans"):
        assert (await ui.http.post(path, data={})).status_code in {303, 403}


async def test_login_page_headers_and_static_assets(ui: Ui) -> None:
    page = await ui.http.get("/ui/login")
    assert page.status_code == 200
    csp = page.headers["content-security-policy"]
    assert "script-src 'self'" in csp
    assert "unsafe-inline" not in csp
    assert "frame-ancestors 'none'" in csp
    assert page.headers["cache-control"] == "no-store"
    assert '<html lang="en">' in page.text
    cookie = page.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    css = await ui.http.get("/ui/static/app.css")
    js = await ui.http.get("/ui/static/htmx.min.js")
    assert css.status_code == js.status_code == 200
    assert "script-src 'self'" in js.headers["content-security-policy"]
    # Inline scripts/handlers are forbidden by the CSP, so none may exist in the HTML.
    assert "onclick=" not in page.text
    assert not re.search(r"<script(?![^>]*\bsrc=)", page.text)


async def test_login_requires_its_own_csrf_token_and_rejects_bad_credentials(ui: Ui) -> None:
    await ui.user("owner@example.com")
    await ui.http.get("/ui/login")
    forged = await ui.http.post(
        "/ui/login", data={"email": "owner@example.com", "password": PASSWORD, "csrf_token": "x"}
    )
    assert forged.status_code == 403
    assert "sentinel_session" not in ui.http.cookies

    wrong = await ui.login("owner@example.com", "not the password at all")
    assert wrong.status_code == 401
    assert "incorrect" in wrong.text
    assert "sentinel_session" not in ui.http.cookies

    good = await ui.login("owner@example.com")
    assert good.status_code == 303
    assert good.headers["location"] == "/ui/projects"
    assert "sentinel_session" in ui.http.cookies
    page = await ui.http.get("/ui/projects")
    assert page.status_code == 200
    assert "owner@example.com" in page.text


async def test_login_is_throttled_after_repeated_failures(ui: Ui) -> None:
    await ui.user("owner@example.com")
    attempts = ui.settings.login_attempts_per_minute
    statuses = [
        (await ui.login("owner@example.com", "wrong password!")).status_code
        for _ in range(attempts + 1)
    ]
    assert statuses[0] == 401
    assert statuses[-1] == 429


async def test_unsafe_requests_need_a_csrf_token_and_same_origin(ui: Ui) -> None:
    await ui.user("owner@example.com")
    await ui.login("owner@example.com")
    missing = await ui.http.post("/ui/projects", data={"name": "No token"})
    assert missing.status_code == 403
    assert "expired" in missing.text
    token = await ui.csrf()
    wrong = await ui.http.post("/ui/projects", data={"name": "Bad", "csrf_token": token[::-1]})
    assert wrong.status_code == 403
    cross = await ui.http.post(
        "/ui/projects",
        data={"name": "Evil", "csrf_token": token},
        headers={"Origin": "https://evil.example"},
    )
    assert cross.status_code == 403
    via_header = await ui.http.post(
        "/ui/projects", data={"name": "Header"}, headers={"X-CSRF-Token": token}
    )
    assert via_header.status_code == 303
    async with ui.sessions() as session:
        names = set(await session.scalars(select(Project.name)))
    assert names == {"Header"}


async def test_logout_revokes_the_session(ui: Ui) -> None:
    await ui.user("owner@example.com")
    await ui.login("owner@example.com")
    stale = ui.http.cookies.get("sentinel_session")
    assert (await ui.post("/ui/logout")).headers["location"] == "/ui/login"
    ui.http.cookies.clear()
    ui.http.cookies.set("sentinel_session", stale or "")
    assert (await ui.http.get("/ui/projects")).status_code == 303


# ------------------------------------------------------------------- projects / targets
async def test_projects_targets_and_escaping(ui: Ui) -> None:
    await ui.user("owner@example.com")
    await ui.login("owner@example.com")
    created = await ui.post("/ui/projects", name=XSS)
    assert created.status_code == 303
    detail = await ui.http.get(created.headers["location"])
    assert detail.status_code == 200
    assert "Project created." in detail.text  # flash message, then consumed
    assert XSS not in detail.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in detail.text
    assert "Project created." not in (await ui.http.get(created.headers["location"])).text

    duplicate = await ui.post("/ui/projects", name=XSS)
    assert "already exists" in (await ui.http.get(duplicate.headers["location"])).text
    listing = await ui.http.get("/ui/projects")
    assert XSS not in listing.text

    pid = int(created.headers["location"].rsplit("/", 1)[1])
    bad = await ui.post(f"/ui/projects/{pid}/targets", url="ftp://example.com")
    assert "Not a valid target" in (await ui.http.get(bad.headers["location"])).text
    added = await ui.post(f"/ui/projects/{pid}/targets", url="https://example.com/ignored")
    target_page = await ui.http.get(added.headers["location"])
    assert "Ownership not verified" in target_page.text
    assert "_sitesentinel-challenge.example.com" in target_page.text
    assert "Scan now" not in target_page.text


@respx.mock
async def test_verify_scan_and_inspect_findings(ui: Ui, tls_probe: FakeTlsProbe) -> None:
    owner_id = await ui.user("owner@example.com")
    _pid, tid = await _seed_project(ui, owner_id)
    await ui.login("owner@example.com")

    page = await ui.http.get(f"/ui/targets/{tid}")
    token = re.search(r"<pre><code>(\w+)</code></pre>", page.text)
    assert token is not None
    proof = respx.get(f"https://example.com{well_known_path(token.group(1))}")
    proof.respond(200, text="wrong")
    failed = await ui.post(f"/ui/targets/{tid}/verify", method="well_known_file")
    assert "Verification failed" in (await ui.http.get(failed.headers["location"])).text
    proof.respond(200, text=token.group(1))
    ok = await ui.post(f"/ui/targets/{tid}/verify", method="well_known_file")
    assert "Ownership verified" in (await ui.http.get(ok.headers["location"])).text
    nope = await ui.post(f"/ui/targets/{tid}/verify", method="local_dev")
    assert "CLI-only" in (await ui.http.get(nope.headers["location"])).text

    await _scan_and_inspect(ui, tid, tls_probe)


async def _scan_and_inspect(ui: Ui, tid: int, tls_probe: FakeTlsProbe) -> None:
    queued = await ui.post(f"/ui/targets/{tid}/scans")
    scan_url = queued.headers["location"]
    scan_id = int(scan_url.rsplit("/", 1)[1])
    busy = await ui.post(f"/ui/targets/{tid}/scans")
    assert "already queued" in (await ui.http.get(busy.headers["location"])).text

    waiting = await ui.http.get(scan_url)
    assert "waiting for the worker" in waiting.text
    assert 'hx-trigger="every 3s"' in waiting.text
    poll = await ui.http.get(f"/ui/scans/{scan_id}/status")
    assert "hx-refresh" not in poll.headers

    respx.get("https://example.com/").respond(
        200, headers={"Content-Type": "text/html", "Server": "nginx/1.2.3"}, text="<p>hi</p>"
    )
    respx.route(host="example.com").respond(404)
    service = ScanService(
        ui.sessions,
        ui.settings,
        client_factory=lambda s: PoliteClient(s, resolver=public_resolver),
        tls_probe_factory=lambda _s: tls_probe,
        dns_factory=lambda _s: StaticDnsResolver(),
    )
    assert (await Worker(ui.sessions, ui.settings, service, worker_id="w").run_once()).executed == 1
    async with ui.sessions() as session, session.begin():
        scan = await session.get(Scan, scan_id)
        assert scan is not None
        session.add(
            Finding(
                scan_id=scan_id,
                check_id="test.xss",
                fingerprint="f" * 64,
                title=f"Injected {XSS}",
                severity=Severity.HIGH,
                category=Category.CONTENT,
                url="https://example.com/?q=<img src=x onerror=alert(1)>",
                remediation=f"Escape {XSS}",
                evidence={"snippet": "<b onmouseover=alert(1)>"},
            )
        )

    done = await ui.http.get(f"/ui/scans/{scan_id}/status")
    assert done.headers["hx-refresh"] == "true"
    result = await ui.http.get(scan_url)
    assert result.status_code == 200
    assert "Scan finished" in result.text
    assert "Grade per category" in result.text
    assert "first successful scan" in result.text
    for raw in (XSS, "<img src=x", "<b onmouseover"):
        assert raw not in result.text
    assert "Injected &lt;script&gt;" in result.text
    assert f"/api/v1/scans/{scan_id}/report?format=sarif" in result.text

    filtered = await ui.http.get(scan_url, params={"severity": "high", "category": "content"})
    assert "test.xss" in filtered.text
    none = await ui.http.get(scan_url, params={"severity": "high", "category": "dns"})
    assert "No findings match" in none.text
    junk = await ui.http.get(scan_url, params={"severity": "nonsense'\"<"})
    assert junk.status_code == 200
    assert "nonsense" not in junk.text

    history = await ui.http.get(f"/ui/targets/{tid}")
    assert f"/ui/scans/{scan_id}" in history.text
    html_report = await ui.http.get(f"/api/v1/scans/{scan_id}/report?format=html")
    assert html_report.status_code == 200  # the session cookie authorises report links

    queued_again = await ui.post(f"/ui/targets/{tid}/scans")
    assert queued_again.status_code == 303
    second_id = int(queued_again.headers["location"].rsplit("/", 1)[1])
    assert second_id > scan_id
    async with ui.sessions() as session:
        assert (await session.get(Scan, second_id)).status is ScanStatus.QUEUED  # type: ignore[union-attr]


async def test_schedule_revoke_and_delete(ui: Ui) -> None:
    owner_id = await ui.user("owner@example.com")
    pid, tid = await _seed_project(ui, owner_id)
    async with ui.sessions() as session, session.begin():
        target = await session.get(Target, tid)
        assert target is not None
        target.verified_at = datetime.now(tz=UTC)
    await ui.login("owner@example.com")

    on = await ui.post(f"/ui/targets/{tid}/schedule", hours="12")
    assert "every 12 h" in (await ui.http.get(on.headers["location"])).text
    bad = await ui.post(f"/ui/targets/{tid}/schedule", hours="0")
    assert "1 to 8760" in (await ui.http.get(bad.headers["location"])).text
    junk = await ui.post(f"/ui/targets/{tid}/schedule", hours="abc")
    assert junk.status_code == 422
    off = await ui.post(f"/ui/targets/{tid}/schedule", hours="")
    assert "turned off" in (await ui.http.get(off.headers["location"])).text

    revoked = await ui.post(f"/ui/targets/{tid}/revoke")
    assert "new token" in (await ui.http.get(revoked.headers["location"])).text
    deleted = await ui.post(f"/ui/targets/{tid}/delete")
    assert deleted.headers["location"] == f"/ui/projects/{pid}"
    assert (await ui.http.get(f"/ui/targets/{tid}")).status_code == 404
    gone = await ui.post(f"/ui/projects/{pid}/delete")
    assert gone.headers["location"] == "/ui/projects"
    assert (await ui.http.get(f"/ui/projects/{pid}")).status_code == 404


# --------------------------------------------------------------------------- RBAC
async def test_viewers_read_but_cannot_write_and_strangers_see_nothing(ui: Ui) -> None:
    owner_id = await ui.user("owner@example.com")
    viewer_id = await ui.user("viewer@example.com")
    await ui.user("stranger@example.com")
    pid, tid = await _seed_project(ui, owner_id)
    async with ui.sessions() as session, session.begin():
        session.add(ProjectMember(project_id=pid, user_id=viewer_id, role=Role.VIEWER))

    await ui.login("viewer@example.com")
    project = await ui.http.get(f"/ui/projects/{pid}")
    assert project.status_code == 200
    assert "Add a target" not in project.text
    assert "Delete project" not in project.text
    target = await ui.http.get(f"/ui/targets/{tid}")
    assert target.status_code == 200
    assert "Prove ownership" not in target.text
    assert "_sitesentinel-challenge" not in target.text
    settings = await ui.http.get(f"/ui/projects/{pid}/settings")
    assert "Add a channel" not in settings.text
    for path, data in (
        (f"/ui/projects/{pid}/targets", {"url": "https://other.example"}),
        (f"/ui/targets/{tid}/scans", {}),
        (f"/ui/targets/{tid}/verify", {"method": "dns_txt"}),
        (f"/ui/targets/{tid}/delete", {}),
        (f"/ui/projects/{pid}/delete", {}),
        (f"/ui/projects/{pid}/members", {"email": "x@example.com", "role": "owner"}),
        (f"/ui/projects/{pid}/notifications", {"kind": "email", "destination": "a@b.example"}),
    ):
        assert (await ui.post(path, **data)).status_code == 403, path

    async with fresh_client(ui.services) as other:
        stranger = Ui(other, ui.sessions, ui.settings, ui.services)
        await stranger.login("stranger@example.com")
        for path in (f"/ui/projects/{pid}", f"/ui/targets/{tid}", f"/ui/projects/{pid}/settings"):
            assert (await other.get(path)).status_code == 404, path
        assert (await stranger.post(f"/ui/targets/{tid}/scans")).status_code == 404
        assert "Demo" not in (await other.get("/ui/projects")).text
    async with ui.sessions() as session:
        assert await session.scalar(select(Target.id).where(Target.id == tid)) == tid


async def test_members_and_notification_channels(ui: Ui) -> None:
    owner_id = await ui.user("owner@example.com")
    await ui.user("viewer@example.com")
    pid, _tid = await _seed_project(ui, owner_id)
    await ui.login("owner@example.com")
    back = f"/ui/projects/{pid}/settings"

    async def flash(response: httpx.Response) -> str:
        assert response.headers["location"] == back
        return (await ui.http.get(back)).text

    assert "viewer@example.com is now viewer" in await flash(
        await ui.post(f"{back[:-9]}/members", email="viewer@example.com", role="viewer")
    )
    assert "No user with that e-mail" in await flash(
        await ui.post(f"{back[:-9]}/members", email="ghost@example.com", role="viewer")
    )
    assert "Choose owner or viewer" in await flash(
        await ui.post(f"{back[:-9]}/members", email="viewer@example.com", role="root")
    )
    assert "at least one owner" in await flash(
        await ui.post(f"{back[:-9]}/members", email="owner@example.com", role="viewer")
    )
    assert "at least one owner" in await flash(
        await ui.post(f"{back[:-9]}/members/{owner_id}/remove")
    )
    async with ui.sessions() as session:
        viewer = await session.scalar(select(User).where(User.email == "viewer@example.com"))
        assert viewer is not None
        viewer_id = viewer.id
    assert "Member removed" in await flash(await ui.post(f"{back[:-9]}/members/{viewer_id}/remove"))
    assert (await ui.post(f"{back[:-9]}/members/{viewer_id}/remove")).status_code == 404

    assert "Channel added" in await flash(
        await ui.post(
            f"{back[:-9]}/notifications",
            kind="email",
            destination="ops@example.com",
            min_severity="high",
        )
    )
    page = await ui.http.get(back)
    assert "ops@example.com" in page.text
    assert "SENTINEL_SMTP_HOST" in page.text
    assert "https" in await flash(
        await ui.post(
            f"{back[:-9]}/notifications",
            kind="webhook",
            destination="ftp://x.example",
            min_severity="low",
        )
    )
    assert "Check the channel type" in await flash(
        await ui.post(f"{back[:-9]}/notifications", kind="carrier-pigeon", destination="x")
    )

    hook = await ui.post(
        f"{back[:-9]}/notifications",
        kind="webhook",
        destination="http://hooks.example/in",
        min_severity="low",
    )
    assert hook.status_code == 200  # rendered directly: the secret is never in a cookie or URL
    secret = re.search(r"<code>([\w-]{30,})</code>", hook.text)
    assert secret is not None
    assert secret.group(1) not in str(hook.headers)
    assert secret.group(1) not in (await ui.http.get(back)).text
    async with ui.sessions() as session:
        ids = list(await session.scalars(select(NotificationChannel.id)))
    assert len(ids) == 2
    assert "Channel removed" in await flash(
        await ui.post(f"{back[:-9]}/notifications/{ids[0]}/delete")
    )
    assert (await ui.post(f"{back[:-9]}/notifications/99999/delete")).status_code == 404


async def test_api_keys_are_shown_once_and_revocable(ui: Ui) -> None:
    await ui.user("owner@example.com")
    await ui.login("owner@example.com")
    created = await ui.post("/ui/settings/api-keys", name="GitHub Actions")
    assert created.status_code == 200
    key = re.search(r"<code>(ss_[\w-]+)</code>", created.text)
    assert key is not None
    assert (await ui.http.get("/ui/settings")).text.count(key.group(1)) == 0
    assert "GitHub Actions" in (await ui.http.get("/ui/settings")).text
    # The key really authenticates against the REST API.
    api = await ui.http.get("/api/v1/auth/me", headers={"X-API-Key": key.group(1)})
    assert api.status_code == 200
    key_id = re.search(
        r"/ui/settings/api-keys/(\d+)/revoke", (await ui.http.get("/ui/settings")).text
    )
    assert key_id is not None
    revoked = await ui.post(f"/ui/settings/api-keys/{key_id.group(1)}/revoke")
    assert "revoked" in (await ui.http.get(revoked.headers["location"])).text
    assert (
        await ui.http.get("/api/v1/auth/me", headers={"X-API-Key": key.group(1)})
    ).status_code == 401
    assert (await ui.post("/ui/settings/api-keys/999/revoke")).status_code == 404
    empty = await ui.post("/ui/settings/api-keys", name="")
    assert "Name the key" in (await ui.http.get(empty.headers["location"])).text


async def test_forged_flash_cookie_and_error_pages(ui: Ui) -> None:
    await ui.user("owner@example.com")
    await ui.login("owner@example.com")
    ui.http.cookies.set("sentinel_flash", "e30=.deadbeef", path="/ui")
    assert "alert(1)" not in (await ui.http.get("/ui/projects")).text
    missing = await ui.http.get("/ui/targets/424242")
    assert missing.status_code == 404
    assert "text/html" in missing.headers["content-type"]
    assert (await ui.http.get("/ui/targets/abc")).status_code == 422
    assert (await ui.http.get("/ui/nowhere")).status_code == 404
    # The REST API keeps its JSON envelope.
    assert (await ui.http.get("/api/v1/targets/424242")).json()["error"]["code"] == "not_found"


# ----------------------------------------------------------------- template hygiene
def test_templates_never_disable_escaping_or_use_inline_script() -> None:
    templates = list(Path(TEMPLATE_DIR).glob("*.html"))
    assert len(templates) >= 9
    for template in templates:
        text = template.read_text()
        assert "|safe" not in text.replace(" ", ""), template.name
        assert "autoescape" not in text, template.name
        assert not re.search(r"\son[a-z]+=", text), template.name
        assert not re.search(r"<script(?![^>]*\bsrc=)", text), template.name
        assert "javascript:" not in text, template.name
        assert "{% raw" not in text, template.name
    for form in (t for t in templates if 'method="post"' in t.read_text()):
        body = form.read_text()
        assert body.count('method="post"') <= body.count('name="csrf_token"'), form.name
