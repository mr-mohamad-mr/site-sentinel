"""Dashboard routes (server-rendered, ``/ui``). Not part of the OpenAPI document.

Every state-changing route is a POST guarded by ``UiSessionDep`` (session + CSRF) and the
same RBAC helpers as the REST API: non-members get 404, viewers get 403 on writes. After a
successful POST the browser is redirected (PRG) with a signed flash message.
"""

from __future__ import annotations

import secrets
from datetime import timedelta
from typing import Annotated, Any, TypeVar

from fastapi import APIRouter, Path, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from site_sentinel.api.deps import (
    SESSION_COOKIE,
    AppServices,
    DbDep,
    ServicesDep,
    require_project_role,
    require_scan,
    require_target,
    set_session_cookie,
)
from site_sentinel.api.errors import ApiError
from site_sentinel.api.routes.projects import validate_destination
from site_sentinel.api.schemas import NotificationIn
from site_sentinel.auth.credentials import csrf_token_for
from site_sentinel.auth.service import AuthService, LastOwnerError
from site_sentinel.db.base import utcnow
from site_sentinel.db.models import (
    Finding,
    NotificationChannel,
    Project,
    ProjectMember,
    Scan,
    Target,
    User,
)
from site_sentinel.domain import (
    Category,
    NotificationKind,
    Role,
    ScanStatus,
    Severity,
    VerificationMethod,
)
from site_sentinel.scanning import ScanAlreadyActiveError, previous_scan, queue_scan, scan_diff
from site_sentinel.targets.service import (
    TargetNotVerifiedError,
    TargetService,
    VerificationFailedError,
)
from site_sentinel.ui.support import (
    FLASH_COOKIE,
    LOGIN_COOKIE,
    UiSession,
    UiSessionDep,
    flash_redirect,
    pop_flash,
    read_form,
    redirect,
    verify_login_csrf,
)
from site_sentinel.ui.templating import SEVERITY_ORDER, render
from site_sentinel.urls import InvalidTargetURLError
from site_sentinel.verification.service import (
    OwnershipVerifier,
    dns_record_name,
    dns_txt_value,
    well_known_path,
)

__all__ = ["router"]

router = APIRouter(prefix="/ui", include_in_schema=False)

Id = Annotated[int, Path(ge=1)]
_E = TypeVar("_E", Severity, Category)
PAGE_SIZE = 20
FINDINGS_LIMIT = 500


def _page(  # noqa: PLR0913 - request, services, session, template, context, status
    request: Request,
    services: AppServices,
    session: UiSession,
    template: str,
    context: dict[str, Any],
    *,
    status_code: int = 200,
) -> HTMLResponse:
    flash = pop_flash(request, services)
    response = render(
        request,
        template,
        {"user": session.user, "csrf": session.csrf, "flash": flash, **context},
        status_code=status_code,
    )
    if request.cookies.get(FLASH_COOKIE):
        response.delete_cookie(FLASH_COOKIE, path="/ui")
    return response


# ------------------------------------------------------------------------ sign-in
@router.get("")
async def index() -> RedirectResponse:
    return redirect("/ui/projects")


@router.get("/login")
async def login_form(request: Request, services: ServicesDep) -> Response:
    nonce = secrets.token_urlsafe(24)
    csrf = csrf_token_for(nonce, services.settings.secret_key.get_secret_value())
    response = render(request, "login.html", {"user": None, "csrf": csrf, "error": None})
    response.set_cookie(
        LOGIN_COOKIE,
        nonce,
        max_age=600,
        httponly=True,
        secure=services.settings.session_cookie_secure,
        samesite="strict",
        path="/ui",
    )
    return response


@router.post("/login")
async def login_submit(request: Request, db: DbDep, services: ServicesDep) -> Response:
    form = await read_form(request)
    if not verify_login_csrf(request, form, services):
        raise ApiError(403, "csrf_failed", "the sign-in form expired; reload the page")
    email = form.get("email")
    client = request.client.host if request.client else "unknown"
    key = f"{client}|{email.lower()}"
    wait = services.login_throttle.retry_after(key)
    problem = None
    if wait > 0:
        problem = f"Too many failed attempts. Try again in {int(wait) + 1} seconds."
    else:
        auth = AuthService(db, services.settings)
        user = await auth.authenticate(email, form.values.get("password", ""))
        if user is None:
            services.login_throttle.record_failure(key)
            problem = "E-mail or password is incorrect."
        else:
            services.login_throttle.reset(key)
            grant = await auth.create_session(user)
            response = redirect("/ui/projects")
            set_session_cookie(response, services.settings, grant.token)
            response.delete_cookie(LOGIN_COOKIE, path="/ui")
            return response
    nonce = request.cookies.get(LOGIN_COOKIE, "")
    csrf = csrf_token_for(nonce, services.settings.secret_key.get_secret_value())
    return render(
        request,
        "login.html",
        {"user": None, "csrf": csrf, "error": problem, "email": email},
        status_code=429 if wait > 0 else 401,
    )


@router.post("/logout")
async def logout(session: UiSessionDep, db: DbDep, services: ServicesDep) -> Response:
    await AuthService(db, services.settings).revoke_session(session.token)
    response = redirect("/ui/login")
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


# ----------------------------------------------------------------------- projects
@router.get("/projects")
async def projects(
    request: Request, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> HTMLResponse:
    rows = await db.execute(
        select(Project, ProjectMember.role)
        .join(ProjectMember, ProjectMember.project_id == Project.id)
        .where(ProjectMember.user_id == session.user.id)
        .order_by(Project.name)
    )
    items = []
    for project, role in rows:
        count = await db.scalar(
            select(func.count()).select_from(Target).where(Target.project_id == project.id)
        )
        items.append({"project": project, "role": role.value, "targets": count or 0})
    return _page(request, services, session, "projects.html", {"projects": items})


@router.post("/projects")
async def create_project(
    request: Request, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    name = (await read_form(request)).get("name")
    if not name or len(name) > 120:  # noqa: PLR2004
        return flash_redirect(
            "/ui/projects", services, "Give the project a name (max 120).", kind="error"
        )
    if await db.scalar(select(Project.id).where(Project.name == name)) is not None:
        return flash_redirect(
            "/ui/projects", services, "A project with that name already exists.", kind="error"
        )
    project = Project(name=name)
    db.add(project)
    await db.flush()
    db.add(ProjectMember(project_id=project.id, user_id=session.user.id, role=Role.OWNER))
    try:
        await db.flush()
    except IntegrityError:  # pragma: no cover - lost a race on the unique name
        return flash_redirect(
            "/ui/projects", services, "A project with that name already exists.", kind="error"
        )
    return flash_redirect(f"/ui/projects/{project.id}", services, "Project created.")


@router.get("/projects/{project_id}")
async def project_detail(
    project_id: Id, request: Request, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> HTMLResponse:
    role = await require_project_role(db, services, session.user, project_id, Role.VIEWER)
    project = await db.get(Project, project_id)
    targets = list(
        await db.scalars(select(Target).where(Target.project_id == project_id).order_by(Target.id))
    )
    latest: dict[int, Scan | None] = {}
    for target in targets:
        latest[target.id] = await db.scalar(
            select(Scan)
            .where(Scan.target_id == target.id)
            .order_by(Scan.created_at.desc(), Scan.id.desc())
            .limit(1)
        )
    return _page(
        request,
        services,
        session,
        "project.html",
        {"project": project, "role": role.value, "targets": targets, "latest": latest},
    )


@router.post("/projects/{project_id}/targets")
async def add_target(
    project_id: Id, request: Request, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    await require_project_role(db, services, session.user, project_id, Role.OWNER)
    url = (await read_form(request)).get("url")
    back = f"/ui/projects/{project_id}"
    try:
        target = await TargetService(db, services.settings).add_target(project_id, url)
    except InvalidTargetURLError as exc:
        return flash_redirect(back, services, f"Not a valid target: {exc}", kind="error")
    return flash_redirect(
        f"/ui/targets/{target.id}", services, "Target ready. Prove ownership to enable scans."
    )


@router.post("/projects/{project_id}/delete")
async def delete_project(
    project_id: Id, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    await require_project_role(db, services, session.user, project_id, Role.OWNER)
    project = await db.get(Project, project_id)
    if project is not None:
        await db.delete(project)
    return flash_redirect("/ui/projects", services, "Project deleted.")


async def _settings_page(  # noqa: PLR0913 - one argument per collaborator
    request: Request,
    session: UiSession,
    db: AsyncSession,
    services: AppServices,
    project_id: int,
    *,
    new_secret: str | None = None,
) -> HTMLResponse:
    role = await require_project_role(db, services, session.user, project_id, Role.VIEWER)
    project = await db.get(Project, project_id)
    members = await db.execute(
        select(ProjectMember.user_id, User.email, ProjectMember.role)
        .join(User, User.id == ProjectMember.user_id)
        .where(ProjectMember.project_id == project_id)
        .order_by(User.email)
    )
    channels = list(
        await db.scalars(
            select(NotificationChannel)
            .where(NotificationChannel.project_id == project_id)
            .order_by(NotificationChannel.id)
        )
    )
    return _page(
        request,
        services,
        session,
        "project_settings.html",
        {
            "project": project,
            "role": role.value,
            "members": [{"user_id": u, "email": e, "role": r.value} for u, e, r in members],
            "channels": channels,
            "severities": [s.value for s in Severity],
            "smtp_enabled": services.settings.smtp_enabled,
            "new_secret": new_secret,
        },
    )


@router.get("/projects/{project_id}/settings")
async def project_settings(
    project_id: Id, request: Request, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> HTMLResponse:
    return await _settings_page(request, session, db, services, project_id)


@router.post("/projects/{project_id}/members")
async def put_member(
    project_id: Id, request: Request, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    await require_project_role(db, services, session.user, project_id, Role.OWNER)
    form = await read_form(request)
    back = f"/ui/projects/{project_id}/settings"
    try:
        role = Role(form.get("role"))
    except ValueError:
        return flash_redirect(back, services, "Choose owner or viewer.", kind="error")
    auth = AuthService(db, services.settings)
    user = await auth.get_user_by_email(form.get("email"))
    if user is None:
        return flash_redirect(
            back, services, "No user with that e-mail; create the account first.", kind="error"
        )
    try:
        await auth.set_role(project_id, user.id, role)
    except LastOwnerError as exc:
        return flash_redirect(back, services, str(exc).capitalize() + ".", kind="error")
    return flash_redirect(back, services, f"{user.email} is now {role.value}.")


@router.post("/projects/{project_id}/members/{user_id}/remove")
async def remove_member(
    project_id: Id, user_id: Id, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    await require_project_role(db, services, session.user, project_id, Role.OWNER)
    back = f"/ui/projects/{project_id}/settings"
    try:
        removed = await AuthService(db, services.settings).remove_member(project_id, user_id)
    except LastOwnerError as exc:
        return flash_redirect(back, services, str(exc).capitalize() + ".", kind="error")
    if not removed:
        raise ApiError(404, "not_found", "member not found")
    return flash_redirect(back, services, "Member removed.")


@router.post("/projects/{project_id}/notifications")
async def add_notification(
    project_id: Id, request: Request, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    await require_project_role(db, services, session.user, project_id, Role.OWNER)
    form = await read_form(request)
    back = f"/ui/projects/{project_id}/settings"
    try:
        body = NotificationIn(
            kind=NotificationKind(form.get("kind")),
            destination=form.get("destination"),
            min_severity=Severity(form.get("min_severity", "medium")),
        )
        destination = validate_destination(body, production=services.settings.is_production)
    except (ValueError, ApiError) as exc:
        text = (
            exc.message
            if isinstance(exc, ApiError)
            else "Check the channel type, destination and severity."
        )
        return flash_redirect(back, services, text, kind="error")
    secret = secrets.token_urlsafe(32) if body.kind is NotificationKind.WEBHOOK else None
    db.add(
        NotificationChannel(
            project_id=project_id,
            kind=body.kind,
            destination=destination,
            secret=secret,
            min_severity=body.min_severity,
        )
    )
    await db.flush()
    if secret is None:
        return flash_redirect(back, services, "Channel added.")
    # Rendered directly (not redirected) so the signing secret never sits in a cookie or URL.
    return await _settings_page(request, session, db, services, project_id, new_secret=secret)


@router.post("/projects/{project_id}/notifications/{channel_id}/delete")
async def delete_notification(
    project_id: Id, channel_id: Id, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    await require_project_role(db, services, session.user, project_id, Role.OWNER)
    channel = await db.get(NotificationChannel, channel_id)
    if channel is None or channel.project_id != project_id:
        raise ApiError(404, "not_found", "notification channel not found")
    await db.delete(channel)
    return flash_redirect(f"/ui/projects/{project_id}/settings", services, "Channel removed.")


# ------------------------------------------------------------------------ targets
@router.get("/targets/{target_id}")
async def target_detail(  # noqa: PLR0913 - FastAPI dependencies and query parameters
    target_id: Id,
    request: Request,
    *,
    session: UiSessionDep,
    db: DbDep,
    services: ServicesDep,
    page: Annotated[int, Query(ge=1, le=10_000)] = 1,
) -> HTMLResponse:
    target, role = await require_target(db, services, session.user, target_id, Role.VIEWER)
    project = await db.get(Project, target.project_id)
    total = (
        await db.scalar(select(func.count()).select_from(Scan).where(Scan.target_id == target.id))
        or 0
    )
    scans = list(
        await db.scalars(
            select(Scan)
            .where(Scan.target_id == target.id)
            .order_by(Scan.created_at.desc(), Scan.id.desc())
            .limit(PAGE_SIZE)
            .offset((page - 1) * PAGE_SIZE)
        )
    )
    verification = None
    if role is Role.OWNER and not target.is_verified:
        verification = {
            "dns_name": dns_record_name(target.hostname),
            "dns_value": dns_txt_value(target.verification_token),
            "file_url": target.base_url + well_known_path(target.verification_token),
            "file_content": target.verification_token,
        }
    return _page(
        request,
        services,
        session,
        "target.html",
        {
            "target": target,
            "project": project,
            "role": role.value,
            "scans": scans,
            "verification": verification,
            "page": page,
            "has_next": page * PAGE_SIZE < total,
            "total": total,
            "methods": [VerificationMethod.DNS_TXT.value, VerificationMethod.WELL_KNOWN_FILE.value],
            "dev_mode": not services.settings.is_production,
        },
    )


@router.post("/targets/{target_id}/verify")
async def verify_target(
    target_id: Id, request: Request, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    target, _ = await require_target(db, services, session.user, target_id, Role.OWNER)
    back = f"/ui/targets/{target_id}"
    try:
        method = VerificationMethod((await read_form(request)).get("method"))
    except ValueError:
        return flash_redirect(back, services, "Choose a verification method.", kind="error")
    if method is VerificationMethod.LOCAL_DEV:
        return flash_redirect(back, services, "Local-dev verification is CLI-only.", kind="error")
    settings = services.settings
    async with services.client_factory(settings) as client:
        verifier = OwnershipVerifier(settings, client, txt_lookup=services.txt_lookup)
        try:
            await TargetService(db, settings).verify(target.id, method, verifier)
        except VerificationFailedError as exc:
            return flash_redirect(back, services, f"Verification failed: {exc}", kind="error")
    return flash_redirect(back, services, "Ownership verified. You can scan this target now.")


@router.post("/targets/{target_id}/revoke")
async def revoke_target(
    target_id: Id, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    target, _ = await require_target(db, services, session.user, target_id, Role.OWNER)
    await TargetService(db, services.settings).revoke(target.id)
    return flash_redirect(
        f"/ui/targets/{target_id}", services, "Verification revoked; a new token was issued."
    )


@router.post("/targets/{target_id}/schedule")
async def schedule_target(
    target_id: Id, request: Request, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    target, _ = await require_target(db, services, session.user, target_id, Role.OWNER)
    back = f"/ui/targets/{target_id}"
    hours = (await read_form(request)).int_or_none("hours")
    if hours is not None and not 1 <= hours <= 24 * 365:
        return flash_redirect(back, services, "Interval must be 1 to 8760 hours.", kind="error")
    target.scan_interval_hours = hours
    target.next_scan_at = utcnow() + timedelta(hours=hours) if hours else None
    note = f"Re-scan every {hours} h." if hours else "Scheduled re-scans turned off."
    return flash_redirect(back, services, note)


@router.post("/targets/{target_id}/scans")
async def start_scan(
    target_id: Id, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    target, _ = await require_target(db, services, session.user, target_id, Role.OWNER)
    back = f"/ui/targets/{target_id}"
    try:
        scan = await queue_scan(db, target)
    except TargetNotVerifiedError:
        return flash_redirect(back, services, "Prove ownership before scanning.", kind="error")
    except ScanAlreadyActiveError as exc:
        return flash_redirect(back, services, str(exc).capitalize() + ".", kind="error")
    return flash_redirect(
        f"/ui/scans/{scan.id}", services, "Scan queued. The worker will pick it up."
    )


@router.post("/targets/{target_id}/delete")
async def delete_target(
    target_id: Id, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    target, _ = await require_target(db, services, session.user, target_id, Role.OWNER)
    project_id = target.project_id
    await db.delete(target)
    return flash_redirect(f"/ui/projects/{project_id}", services, "Target deleted.")


# ------------------------------------------------------------------------- scans
def _finding_rows(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity.rank, f.check_id, f.id))


@router.get("/scans/{scan_id}")
async def scan_detail(  # noqa: PLR0913 - FastAPI dependencies and query parameters
    scan_id: Id,
    request: Request,
    *,
    session: UiSessionDep,
    db: DbDep,
    services: ServicesDep,
    severity: Annotated[str, Query(max_length=16)] = "",
    category: Annotated[str, Query(max_length=16)] = "",
) -> HTMLResponse:
    scan, target, role = await require_scan(db, services, session.user, scan_id, Role.VIEWER)
    query = select(Finding).where(Finding.scan_id == scan.id)
    sev = _parse_enum(Severity, severity)
    cat = _parse_enum(Category, category)
    if sev is not None:
        query = query.where(Finding.severity == sev)
    if cat is not None:
        query = query.where(Finding.category == cat)
    findings = _finding_rows(list(await db.scalars(query.limit(FINDINGS_LIMIT))))
    all_findings = list(await db.scalars(select(Finding).where(Finding.scan_id == scan.id)))
    counts = dict.fromkeys(SEVERITY_ORDER, 0)
    for finding in all_findings:
        counts[finding.severity.value] += 1
    base = await previous_scan(db, scan)
    diff = await scan_diff(db, base, scan) if scan.status is ScanStatus.SUCCEEDED else None
    categories = sorted((scan.category_scores or {}).items())
    return _page(
        request,
        services,
        session,
        "scan.html",
        {
            "scan": scan,
            "target": target,
            "role": role.value,
            "findings": findings,
            "counts": counts,
            "total_findings": len(all_findings),
            "categories": categories,
            "diff": diff,
            "base": base,
            "sev": sev.value if sev else "",
            "cat": cat.value if cat else "",
            "all_severities": SEVERITY_ORDER,
            "all_categories": [c.value for c in Category],
            "active": scan.status in {ScanStatus.QUEUED, ScanStatus.RUNNING},
        },
    )


def _parse_enum(enum_cls: type[_E], raw: str) -> _E | None:
    try:
        return enum_cls(raw) if raw else None
    except ValueError:
        return None


@router.get("/scans/{scan_id}/status")
async def scan_status(
    scan_id: Id, request: Request, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    """htmx polling fragment; once the scan is finished it asks the page to reload itself."""
    scan, _target, _role = await require_scan(db, services, session.user, scan_id, Role.VIEWER)
    if scan.status in {ScanStatus.SUCCEEDED, ScanStatus.FAILED}:
        response = render(request, "_scan_status.html", {"scan": scan, "active": False})
        response.headers["HX-Refresh"] = "true"
        return response
    return render(request, "_scan_status.html", {"scan": scan, "active": True})


# ---------------------------------------------------------------------- settings
@router.get("/settings")
async def account_settings(
    request: Request, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> HTMLResponse:
    keys = await AuthService(db, services.settings).list_api_keys(session.user)
    return _page(request, services, session, "settings.html", {"keys": keys, "new_key": None})


@router.post("/settings/api-keys")
async def create_api_key(
    request: Request, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    name = (await read_form(request)).get("name")
    if not name or len(name) > 100:  # noqa: PLR2004
        return flash_redirect(
            "/ui/settings", services, "Name the key (max 100 characters).", kind="error"
        )
    auth = AuthService(db, services.settings)
    key, _record = await auth.create_api_key(session.user, name)
    keys = await auth.list_api_keys(session.user)
    # Rendered directly (not redirected) so the secret never sits in a cookie or a URL.
    return _page(request, services, session, "settings.html", {"keys": keys, "new_key": key})


@router.post("/settings/api-keys/{key_id}/revoke")
async def revoke_api_key(
    key_id: Id, session: UiSessionDep, db: DbDep, services: ServicesDep
) -> Response:
    if not await AuthService(db, services.settings).revoke_api_key(session.user, key_id):
        raise ApiError(404, "not_found", "API key not found")
    return flash_redirect("/ui/settings", services, "API key revoked.")
