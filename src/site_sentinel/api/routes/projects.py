"""Projects, members (RBAC) and notification channels."""

from __future__ import annotations

import secrets
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import APIRouter, Path, Query, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from site_sentinel.api.deps import (
    ERROR_RESPONSES,
    DbDep,
    PrincipalDep,
    ServicesDep,
    require_project_role,
)
from site_sentinel.api.errors import ApiError
from site_sentinel.api.schemas import (
    MemberIn,
    MemberOut,
    NotificationCreated,
    NotificationIn,
    NotificationOut,
    Page,
    ProjectIn,
    ProjectOut,
)
from site_sentinel.auth.service import AuthService, LastOwnerError, normalize_email
from site_sentinel.db.models import NotificationChannel, Project, ProjectMember, User
from site_sentinel.domain import NotificationKind, Role

router = APIRouter(prefix="/api/v1/projects", tags=["projects"], responses=ERROR_RESPONSES)

ProjectId = Annotated[int, Path(ge=1)]
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0)]


@router.get("")
async def list_projects(
    principal: PrincipalDep, db: DbDep, limit: Limit = 20, offset: Offset = 0
) -> Page[ProjectOut]:
    base = (
        select(Project, ProjectMember.role)
        .join(ProjectMember, ProjectMember.project_id == Project.id)
        .where(ProjectMember.user_id == principal.user.id)
    )
    total = await db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = await db.execute(base.order_by(Project.id).limit(limit).offset(offset))
    items = [
        ProjectOut(id=p.id, name=p.name, created_at=p.created_at, role=role) for p, role in rows
    ]
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_project(body: ProjectIn, principal: PrincipalDep, db: DbDep) -> ProjectOut:
    name = body.name.strip()
    if await db.scalar(select(Project.id).where(Project.name == name)) is not None:
        raise ApiError(409, "conflict", "a project with this name already exists")
    project = Project(name=name)
    db.add(project)
    await db.flush()
    db.add(ProjectMember(project_id=project.id, user_id=principal.user.id, role=Role.OWNER))
    try:
        await db.flush()
    except IntegrityError:
        raise ApiError(409, "conflict", "a project with this name already exists") from None
    return ProjectOut(
        id=project.id, name=project.name, created_at=project.created_at, role=Role.OWNER
    )


@router.get("/{project_id}")
async def get_project(
    project_id: ProjectId, principal: PrincipalDep, db: DbDep, services: ServicesDep
) -> ProjectOut:
    role = await require_project_role(db, services, principal.user, project_id, Role.VIEWER)
    project = await db.get(Project, project_id)
    if project is None:  # pragma: no cover - membership implies existence (FK)
        raise ApiError(404, "not_found", "project not found")
    return ProjectOut(id=project.id, name=project.name, created_at=project.created_at, role=role)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project(
    project_id: ProjectId, principal: PrincipalDep, db: DbDep, services: ServicesDep
) -> None:
    await require_project_role(db, services, principal.user, project_id, Role.OWNER)
    project = await db.get(Project, project_id)
    if project is not None:
        await db.delete(project)


# ---------------------------------------------------------------------- members


@router.get("/{project_id}/members")
async def list_members(
    project_id: ProjectId, principal: PrincipalDep, db: DbDep, services: ServicesDep
) -> list[MemberOut]:
    await require_project_role(db, services, principal.user, project_id, Role.VIEWER)
    rows = await db.execute(
        select(ProjectMember.user_id, User.email, ProjectMember.role)
        .join(User, User.id == ProjectMember.user_id)
        .where(ProjectMember.project_id == project_id)
        .order_by(User.email)
    )
    return [MemberOut(user_id=uid, email=email, role=role) for uid, email, role in rows]


@router.put("/{project_id}/members")
async def put_member(
    project_id: ProjectId, body: MemberIn, principal: PrincipalDep, db: DbDep, services: ServicesDep
) -> MemberOut:
    await require_project_role(db, services, principal.user, project_id, Role.OWNER)
    auth = AuthService(db, services.settings)
    user = await auth.get_user_by_email(body.email)
    if user is None:
        raise ApiError(404, "not_found", "no user with this e-mail; create the account first")
    try:
        member = await auth.set_role(project_id, user.id, body.role)
    except LastOwnerError as exc:
        raise ApiError(409, "last_owner", str(exc)) from None
    return MemberOut(user_id=user.id, email=user.email, role=member.role)


@router.delete("/{project_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_member(
    project_id: ProjectId,
    user_id: Annotated[int, Path(ge=1)],
    principal: PrincipalDep,
    db: DbDep,
    services: ServicesDep,
) -> None:
    await require_project_role(db, services, principal.user, project_id, Role.OWNER)
    try:
        removed = await AuthService(db, services.settings).remove_member(project_id, user_id)
    except LastOwnerError as exc:
        raise ApiError(409, "last_owner", str(exc)) from None
    if not removed:
        raise ApiError(404, "not_found", "member not found")


# ---------------------------------------------------------------- notifications


def _validate_destination(body: NotificationIn, *, production: bool) -> str:
    destination = body.destination.strip()
    if body.kind is NotificationKind.EMAIL:
        try:
            return normalize_email(destination)
        except ValueError:
            raise ApiError(
                422, "validation_error", "destination must be an e-mail address"
            ) from None
    parts = urlsplit(destination)
    allowed = {"https"} if production else {"https", "http"}
    if parts.scheme not in allowed or not parts.hostname or parts.username or parts.password:
        raise ApiError(
            422, "validation_error", "webhook must be an https:// URL without credentials"
        )
    return destination


@router.get("/{project_id}/notifications")
async def list_notifications(
    project_id: ProjectId, principal: PrincipalDep, db: DbDep, services: ServicesDep
) -> list[NotificationOut]:
    await require_project_role(db, services, principal.user, project_id, Role.VIEWER)
    rows = await db.scalars(
        select(NotificationChannel)
        .where(NotificationChannel.project_id == project_id)
        .order_by(NotificationChannel.id)
    )
    return [NotificationOut.model_validate(r) for r in rows]


@router.post("/{project_id}/notifications", status_code=status.HTTP_201_CREATED)
async def create_notification(
    project_id: ProjectId,
    body: NotificationIn,
    principal: PrincipalDep,
    db: DbDep,
    services: ServicesDep,
) -> NotificationCreated:
    await require_project_role(db, services, principal.user, project_id, Role.OWNER)
    destination = _validate_destination(body, production=services.settings.is_production)
    secret = secrets.token_urlsafe(32) if body.kind is NotificationKind.WEBHOOK else None
    channel = NotificationChannel(
        project_id=project_id,
        kind=body.kind,
        destination=destination,
        secret=secret,
        min_severity=body.min_severity,
    )
    db.add(channel)
    await db.flush()
    return NotificationCreated.model_validate(
        {**NotificationOut.model_validate(channel).model_dump(), "secret": secret}
    )


@router.delete("/{project_id}/notifications/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_notification(
    project_id: ProjectId,
    channel_id: Annotated[int, Path(ge=1)],
    principal: PrincipalDep,
    db: DbDep,
    services: ServicesDep,
) -> None:
    await require_project_role(db, services, principal.user, project_id, Role.OWNER)
    channel = await db.get(NotificationChannel, channel_id)
    if channel is None or channel.project_id != project_id:
        raise ApiError(404, "not_found", "notification channel not found")
    await db.delete(channel)
