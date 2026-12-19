"""ORM models. Every column used in a WHERE/ORDER BY by the services is indexed."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from site_sentinel.db.base import Base, TimestampMixin
from site_sentinel.domain import Category, ScanStatus, Severity, VerificationMethod

__all__ = ["Finding", "Project", "Scan", "Target"]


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
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)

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
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"))
    status: Mapped[ScanStatus] = mapped_column(
        _enum(ScanStatus, "scan_status"), default=ScanStatus.QUEUED, index=True
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    # Per-check execution errors (a crashed check never aborts the scan).
    check_errors: Mapped[dict[str, str]] = mapped_column(JSON, default=dict)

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
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[Severity] = mapped_column(_enum(Severity, "severity"))
    category: Mapped[Category] = mapped_column(_enum(Category, "category"))
    url: Mapped[str] = mapped_column(String(2048))
    remediation: Mapped[str] = mapped_column(Text)
    cwe: Mapped[int | None] = mapped_column(Integer, default=None)
    owasp: Mapped[str | None] = mapped_column(String(64), default=None)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)

    scan: Mapped[Scan] = relationship(back_populates="findings")
