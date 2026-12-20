"""Scan results: details, findings, diffs and report exports (JSON, SARIF, HTML)."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Path, Query
from fastapi.responses import HTMLResponse, JSONResponse, Response
from sqlalchemy import func, select

from site_sentinel.api.deps import ERROR_RESPONSES, DbDep, PrincipalDep, ServicesDep, require_scan
from site_sentinel.api.errors import ApiError
from site_sentinel.api.schemas import DiffOut, FindingOut, Page, ScanOut
from site_sentinel.db.models import Finding, Scan
from site_sentinel.domain import Category, Role, Severity
from site_sentinel.reporting import ScanReport, to_html, to_json, to_sarif
from site_sentinel.scanning import previous_scan, scan_diff

router = APIRouter(prefix="/api/v1/scans", tags=["scans"], responses=ERROR_RESPONSES)

ScanId = Annotated[int, Path(ge=1)]
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"


@router.get("/{scan_id}")
async def get_scan(
    scan_id: ScanId, principal: PrincipalDep, db: DbDep, services: ServicesDep
) -> ScanOut:
    scan, _target, _role = await require_scan(db, services, principal.user, scan_id, Role.VIEWER)
    return ScanOut.model_validate(scan)


@router.get("/{scan_id}/findings")
async def list_findings(  # noqa: PLR0913 - FastAPI dependencies and query parameters
    scan_id: ScanId,
    *,
    principal: PrincipalDep,
    db: DbDep,
    services: ServicesDep,
    severity: Annotated[Severity | None, Query()] = None,
    category: Annotated[Category | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Page[FindingOut]:
    scan, _target, _role = await require_scan(db, services, principal.user, scan_id, Role.VIEWER)
    query = select(Finding).where(Finding.scan_id == scan.id)
    if severity is not None:
        query = query.where(Finding.severity == severity)
    if category is not None:
        query = query.where(Finding.category == category)
    total = await db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = list(await db.scalars(query.order_by(Finding.id).limit(limit).offset(offset)))
    rows.sort(key=lambda f: (-f.severity.rank, f.check_id, f.id))
    return Page(
        items=[FindingOut.model_validate(f) for f in rows], total=total, limit=limit, offset=offset
    )


@router.get("/{scan_id}/diff")
async def diff_scan(
    scan_id: ScanId,
    principal: PrincipalDep,
    db: DbDep,
    services: ServicesDep,
    base: Annotated[int | None, Query(ge=1, description="Defaults to the previous scan.")] = None,
) -> DiffOut:
    head, _target, _role = await require_scan(db, services, principal.user, scan_id, Role.VIEWER)
    if base is None:
        base_scan = await previous_scan(db, head)
    else:
        base_scan = await db.get(Scan, base)
        if base_scan is None or base_scan.target_id != head.target_id:
            raise ApiError(422, "invalid_base", "base must be a scan of the same target")
    diff = await scan_diff(db, base_scan, head)
    return DiffOut(
        base_scan_id=base_scan.id if base_scan else None,
        head_scan_id=head.id,
        new=[FindingOut.model_validate(f) for f in diff.new],
        fixed=[FindingOut.model_validate(f) for f in diff.fixed],
        unchanged_count=len(diff.unchanged),
    )


@router.get(
    "/{scan_id}/report",
    responses={200: {"content": {"application/json": {}, "text/html": {}}}},
)
async def scan_report(
    scan_id: ScanId,
    principal: PrincipalDep,
    db: DbDep,
    services: ServicesDep,
    report_format: Annotated[Literal["json", "sarif", "html"], Query(alias="format")] = "json",
) -> Response:
    scan, target, _role = await require_scan(db, services, principal.user, scan_id, Role.VIEWER)
    findings = list(await db.scalars(select(Finding).where(Finding.scan_id == scan.id)))
    report = ScanReport.from_scan(scan, target, findings)
    filename = f"sitesentinel-scan-{scan.id}"
    if report_format == "html":
        return HTMLResponse(
            to_html(report),
            headers={
                "Content-Security-Policy": REPORT_CSP,
                "Content-Disposition": f'inline; filename="{filename}.html"',
            },
        )
    if report_format == "sarif":
        return JSONResponse(
            to_sarif(report),
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="{filename}.sarif"'},
        )
    return JSONResponse(to_json(report))
