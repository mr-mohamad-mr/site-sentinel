"""Request/response models for REST v1. Responses never expose hashes or secrets."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, Field

from site_sentinel.domain import (
    Category,
    NotificationKind,
    Role,
    ScanStatus,
    Severity,
    VerificationMethod,
)

T = TypeVar("T")


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


class ErrorBody(BaseModel):
    code: str
    message: str
    details: list[dict[str, Any]] | None = None


class ErrorEnvelope(BaseModel):
    error: ErrorBody


# ------------------------------------------------------------------------- auth
class LoginIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)


class RegisterIn(LoginIn):
    pass


class UserOut(_Out):
    id: int
    email: str
    created_at: datetime


class LoginOut(BaseModel):
    user: UserOut
    csrf_token: str = Field(
        description="Send as X-CSRF-Token on unsafe cookie-authenticated calls."
    )
    expires_at: datetime


class MeOut(BaseModel):
    user: UserOut
    authenticated_via: str


class ApiKeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)


class ApiKeyOut(_Out):
    id: int
    name: str
    prefix: str
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


class ApiKeyCreated(ApiKeyOut):
    key: str = Field(description="Shown once. Store it now; only a hash is kept.")


# --------------------------------------------------------------------- projects
class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class ProjectOut(_Out):
    id: int
    name: str
    created_at: datetime
    role: Role


class MemberIn(BaseModel):
    email: str = Field(max_length=254)
    role: Role


class MemberOut(BaseModel):
    user_id: int
    email: str
    role: Role


class NotificationIn(BaseModel):
    kind: NotificationKind
    destination: str = Field(min_length=3, max_length=2048)
    min_severity: Severity = Severity.MEDIUM


class NotificationOut(_Out):
    id: int
    kind: NotificationKind
    destination: str
    min_severity: Severity
    created_at: datetime


class NotificationCreated(NotificationOut):
    secret: str | None = Field(
        default=None,
        description="Webhook HMAC secret, shown once (verify X-SiteSentinel-Signature).",
    )


# ---------------------------------------------------------------------- targets
class TargetIn(BaseModel):
    url: str = Field(min_length=4, max_length=2048)


class TargetPatch(BaseModel):
    scan_interval_hours: int | None = Field(default=None, ge=1, le=24 * 30)


class VerificationInstructions(BaseModel):
    dns_record_name: str
    dns_record_type: str = "TXT"
    dns_record_value: str
    file_url: str
    file_content: str


class TargetOut(_Out):
    id: int
    project_id: int
    base_url: str
    hostname: str
    verified: bool
    verification_method: VerificationMethod | None
    verified_at: datetime | None
    scan_interval_hours: int | None
    next_scan_at: datetime | None
    created_at: datetime
    verification: VerificationInstructions | None = Field(
        default=None, description="Only shown to project owners."
    )


class VerifyIn(BaseModel):
    method: VerificationMethod


# ------------------------------------------------------------------------ scans
class ScanOut(_Out):
    id: int
    target_id: int
    status: ScanStatus
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    score: int | None
    grade: str | None
    category_scores: dict[str, Any]
    checks_run: list[str]
    check_errors: dict[str, str]
    error: str | None
    attempts: int


class FindingOut(_Out):
    id: int
    scan_id: int
    check_id: str
    title: str
    severity: Severity
    category: Category
    url: str
    cwe: int | None
    owasp: str | None
    remediation: str
    evidence: dict[str, Any]
    fingerprint: str


class DiffOut(BaseModel):
    base_scan_id: int | None
    head_scan_id: int
    new: list[FindingOut]
    fixed: list[FindingOut]
    unchanged_count: int


class CheckInfo(BaseModel):
    id: str
    name: str
    category: str
    description: str


class Health(BaseModel):
    status: str
    version: str
    environment: str
