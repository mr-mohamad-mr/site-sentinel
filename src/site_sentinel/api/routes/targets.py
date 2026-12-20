"""Targets: register, prove ownership, schedule, and queue scans."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Path, Query, status
from sqlalchemy import func, select

from site_sentinel.api.deps import (
    ERROR_RESPONSES,
    DbDep,
    PrincipalDep,
    ServicesDep,
    require_project_role,
    require_target,
)
from site_sentinel.api.errors import ApiError
from site_sentinel.api.schemas import (
    Page,
    ScanOut,
    TargetIn,
    TargetOut,
    TargetPatch,
    VerificationInstructions,
    VerifyIn,
)
from site_sentinel.db.base import utcnow
from site_sentinel.db.models import Scan, Target
from site_sentinel.domain import Role, ScanStatus
from site_sentinel.targets.service import TargetService, VerificationFailedError
from site_sentinel.urls import InvalidTargetURLError
from site_sentinel.verification.service import (
    OwnershipVerifier,
    dns_record_name,
    dns_txt_value,
    well_known_path,
)

router = APIRouter(prefix="/api/v1", tags=["targets"], responses=ERROR_RESPONSES)

TargetId = Annotated[int, Path(ge=1)]
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0)]


def target_out(target: Target, role: Role) -> TargetOut:
    instructions = None
    if role is Role.OWNER:
        instructions = VerificationInstructions(
            dns_record_name=dns_record_name(target.hostname),
            dns_record_value=dns_txt_value(target.verification_token),
            file_url=target.base_url + well_known_path(target.verification_token),
            file_content=target.verification_token,
        )
    return TargetOut(
        id=target.id,
        project_id=target.project_id,
        base_url=target.base_url,
        hostname=target.hostname,
        verified=target.is_verified,
        verification_method=target.verification_method,
        verified_at=target.verified_at,
        scan_interval_hours=target.scan_interval_hours,
        next_scan_at=target.next_scan_at,
        created_at=target.created_at,
        verification=instructions,
    )


@router.get("/projects/{project_id}/targets")
async def list_targets(  # noqa: PLR0913 - FastAPI dependencies and query parameters
    project_id: Annotated[int, Path(ge=1)],
    *,
    principal: PrincipalDep,
    db: DbDep,
    services: ServicesDep,
    limit: Limit = 20,
    offset: Offset = 0,
) -> Page[TargetOut]:
    role = await require_project_role(db, services, principal.user, project_id, Role.VIEWER)
    where = Target.project_id == project_id
    total = await db.scalar(select(func.count()).select_from(Target).where(where)) or 0
    rows = await db.scalars(
        select(Target).where(where).order_by(Target.id).limit(limit).offset(offset)
    )
    return Page(items=[target_out(t, role) for t in rows], total=total, limit=limit, offset=offset)


@router.post("/projects/{project_id}/targets", status_code=status.HTTP_201_CREATED)
async def create_target(
    project_id: Annotated[int, Path(ge=1)],
    body: TargetIn,
    principal: PrincipalDep,
    db: DbDep,
    services: ServicesDep,
) -> TargetOut:
    await require_project_role(db, services, principal.user, project_id, Role.OWNER)
    try:
        target = await TargetService(db, services.settings).add_target(project_id, body.url)
    except InvalidTargetURLError as exc:
        raise ApiError(422, "invalid_target_url", str(exc)) from None
    return target_out(target, Role.OWNER)


@router.get("/targets/{target_id}")
async def get_target(
    target_id: TargetId, principal: PrincipalDep, db: DbDep, services: ServicesDep
) -> TargetOut:
    target, role = await require_target(db, services, principal.user, target_id, Role.VIEWER)
    return target_out(target, role)


@router.patch("/targets/{target_id}")
async def update_target(
    target_id: TargetId,
    body: TargetPatch,
    principal: PrincipalDep,
    db: DbDep,
    services: ServicesDep,
) -> TargetOut:
    target, role = await require_target(db, services, principal.user, target_id, Role.OWNER)
    target.scan_interval_hours = body.scan_interval_hours
    target.next_scan_at = (
        utcnow() + timedelta(hours=body.scan_interval_hours) if body.scan_interval_hours else None
    )
    await db.flush()
    return target_out(target, role)


@router.delete("/targets/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_target(
    target_id: TargetId, principal: PrincipalDep, db: DbDep, services: ServicesDep
) -> None:
    target, _role = await require_target(db, services, principal.user, target_id, Role.OWNER)
    await db.delete(target)


@router.post("/targets/{target_id}/verify")
async def verify_target(
    target_id: TargetId, body: VerifyIn, principal: PrincipalDep, db: DbDep, services: ServicesDep
) -> TargetOut:
    target, role = await require_target(db, services, principal.user, target_id, Role.OWNER)
    settings = services.settings
    async with services.client_factory(settings) as client:
        verifier = OwnershipVerifier(settings, client, txt_lookup=services.txt_lookup)
        try:
            await TargetService(db, settings).verify(target.id, body.method, verifier)
        except VerificationFailedError as exc:
            raise ApiError(422, "verification_failed", str(exc)) from None
    return target_out(target, role)


@router.post("/targets/{target_id}/revoke")
async def revoke_target(
    target_id: TargetId, principal: PrincipalDep, db: DbDep, services: ServicesDep
) -> TargetOut:
    target, role = await require_target(db, services, principal.user, target_id, Role.OWNER)
    await TargetService(db, services.settings).revoke(target.id)
    return target_out(target, role)


@router.post("/targets/{target_id}/scans", status_code=status.HTTP_202_ACCEPTED)
async def queue_scan(
    target_id: TargetId, principal: PrincipalDep, db: DbDep, services: ServicesDep
) -> ScanOut:
    target, _role = await require_target(db, services, principal.user, target_id, Role.OWNER)
    if not target.is_verified:
        raise ApiError(409, "target_not_verified", "prove ownership of the target before scanning")
    active = await db.scalar(
        select(Scan.id).where(
            Scan.target_id == target.id,
            Scan.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
        )
    )
    if active is not None:
        raise ApiError(409, "scan_in_progress", f"scan {active} is already queued or running")
    scan = Scan(target_id=target.id, status=ScanStatus.QUEUED)
    db.add(scan)
    await db.flush()
    await db.refresh(scan)
    return ScanOut.model_validate(scan)


@router.get("/targets/{target_id}/scans")
async def list_scans(  # noqa: PLR0913 - FastAPI dependencies and query parameters
    target_id: TargetId,
    *,
    principal: PrincipalDep,
    db: DbDep,
    services: ServicesDep,
    limit: Limit = 20,
    offset: Offset = 0,
) -> Page[ScanOut]:
    target, _role = await require_target(db, services, principal.user, target_id, Role.VIEWER)
    where = Scan.target_id == target.id
    total = await db.scalar(select(func.count()).select_from(Scan).where(where)) or 0
    rows = await db.scalars(
        select(Scan)
        .where(where)
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return Page(
        items=[ScanOut.model_validate(s) for s in rows], total=total, limit=limit, offset=offset
    )
