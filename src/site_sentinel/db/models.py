"""ORM models. Every column used in a WHERE/ORDER BY by the services is indexed."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from site_sentinel.db.base import Base, TimestampMixin, UTCDateTime
from site_sentinel.domain import (
    Category,
    NotificationKind,
    Role,
    ScanStatus,
    Severity,
    VerificationMethod,
)

__all__ = [
    "ApiKey",
    "AuthSession",
    "Finding",
    "NotificationChannel",
    "Project",
    "ProjectMember",
    "Scan",
    "Target",
    "User",
]


def _enum(enum_cls: type[Any], name: str) -> Enum:
    # Store the enum *values* as VARCHAR + CHECK so SQLite and PostgreSQL behave the same
    # and adding a member later is a constraint change, not a type migration.
    return Enum(
        enum_cls,
        name=name,
        native_enum=False,
        create_constraint=True,
        length=32,
        values_callable=lambda members: [m.value for m in members],
        validate_strings=True,
    )


class Project(TimestampMixin, Base):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)

    targets: Mapped[list[Target]] = relationship(
        back_populates="project", cascade="all, delete-orphan", passive_deletes=True
    )
    members: Mapped[list[ProjectMember]] = relationship(
        back_populates="project", cascade="all, delete-orphan", passive_deletes=True
    )


class User(TimestampMixin, Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    # scrypt$N$r$p$salt$hash (see auth.passwords); never the password itself.
    password_hash: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)

    memberships: Mapped[list[ProjectMember]] = relationship(
        back_populates="user", cascade="all, delete-orphan", passive_deletes=True
    )


class ProjectMember(TimestampMixin, Base):
    """RBAC: a user's role in one project (owner or viewer)."""

    __tablename__ = "project_members"
    __table_args__ = (UniqueConstraint("project_id", "user_id", name="uq_project_members_pair"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    role: Mapped[Role] = mapped_column(_enum(Role, "member_role"))

    project: Mapped[Project] = relationship(back_populates="members")
    user: Mapped[User] = relationship(back_populates="memberships")


class ApiKey(TimestampMixin, Base):
    """An API key. Only a SHA-256 of the full key is stored; the prefix is a lookup handle."""

    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    prefix: Mapped[str] = mapped_column(String(16), unique=True)
    key_hash: Mapped[str] = mapped_column(String(64))
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)

    user: Mapped[User] = relationship()


class AuthSession(TimestampMixin, Base):
    """A dashboard session. The cookie carries a random token; only its SHA-256 is stored."""

    __tablename__ = "auth_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)

    user: Mapped[User] = relationship()


class NotificationChannel(TimestampMixin, Base):
    __tablename__ = "notification_channels"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    kind: Mapped[NotificationKind] = mapped_column(_enum(NotificationKind, "notification_kind"))
    destination: Mapped[str] = mapped_column(String(2048))
    # HMAC secret for webhook signatures (shared with the receiver, so stored as-is).
    secret: Mapped[str | None] = mapped_column(String(128), default=None)
    min_severity: Mapped[Severity] = mapped_column(
        _enum(Severity, "severity"), default=Severity.MEDIUM
    )


class Target(TimestampMixin, Base):
    """A site the operator wants to scan. Scans are refused until ``verified_at`` is set."""

    __tablename__ = "targets"
    __table_args__ = (
        UniqueConstraint("project_id", "base_url", name="uq_targets_project_base_url"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    base_url: Mapped[str] = mapped_column(String(2048))
    hostname: Mapped[str] = mapped_column(String(253), index=True)
    verification_token: Mapped[str] = mapped_column(String(128), unique=True)
    verification_method: Mapped[VerificationMethod | None] = mapped_column(
        _enum(VerificationMethod, "verification_method"), default=None
    )
    verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    # Scheduled re-scans: None disables them.
    scan_interval_hours: Mapped[int | None] = mapped_column(Integer, default=None)
    next_scan_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None, index=True)

    project: Mapped[Project] = relationship(back_populates="targets")
    scans: Mapped[list[Scan]] = relationship(
        back_populates="target", cascade="all, delete-orphan", passive_deletes=True
    )

    @property
    def is_verified(self) -> bool:
        return self.verified_at is not None


class Scan(TimestampMixin, Base):
    __tablename__ = "scans"
    __table_args__ = (
        # History pages list a target's scans newest-first.
        Index("ix_scans_target_id_created_at", "target_id", "created_at"),
        # The worker claims the oldest queued scan.
        Index("ix_scans_status_created_at", "status", "created_at"),
        CheckConstraint("score IS NULL OR (score >= 0 AND score <= 100)", name="score_range"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"))
    status: Mapped[ScanStatus] = mapped_column(
        _enum(ScanStatus, "scan_status"), default=ScanStatus.QUEUED, index=True
    )
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    # Per-check execution errors (a crashed check never aborts the scan).
    check_errors: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)
    score: Mapped[int | None] = mapped_column(Integer, default=None)
    grade: Mapped[str | None] = mapped_column(String(2), default=None)
    category_scores: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    checks_run: Mapped[list[str]] = mapped_column(JSON, default=list)
    # DB-backed queue lease (see worker.py).
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_by: Mapped[str | None] = mapped_column(String(64), default=None)
    locked_at: Mapped[datetime | None] = mapped_column(UTCDateTime, default=None)

    target: Mapped[Target] = relationship(back_populates="scans")
    findings: Mapped[list[Finding]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint("cwe IS NULL OR cwe > 0", name="cwe_positive"),
        Index("ix_findings_scan_id_severity", "scan_id", "severity"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    check_id: Mapped[str] = mapped_column(String(80), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True, server_default="")
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[Severity] = mapped_column(_enum(Severity, "severity"))
    category: Mapped[Category] = mapped_column(_enum(Category, "category"))
    url: Mapped[str] = mapped_column(String(2048))
    remediation: Mapped[str] = mapped_column(Text)
    cwe: Mapped[int | None] = mapped_column(Integer, default=None)
    owasp: Mapped[str | None] = mapped_column(String(64), default=None)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)

    scan: Mapped[Scan] = relationship(back_populates="findings")
