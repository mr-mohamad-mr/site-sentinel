"""Target lifecycle: register -> prove ownership -> scannable."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from site_sentinel.config import Settings
from site_sentinel.db.base import utcnow
from site_sentinel.db.models import Project, Target
from site_sentinel.domain import VerificationMethod
from site_sentinel.urls import normalize_target_url
from site_sentinel.verification.service import OwnershipVerifier, generate_token

__all__ = [
    "TargetNotFoundError",
    "TargetNotVerifiedError",
    "TargetService",
    "VerificationFailedError",
]


class TargetNotFoundError(LookupError):
    pass


class TargetNotVerifiedError(PermissionError):
    """Raised whenever anything tries to scan a target whose ownership is unproven."""


class VerificationFailedError(PermissionError):
    pass


class TargetService:
    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self._session = session
        self._settings = settings

    async def create_project(self, name: str) -> Project:
        project = Project(name=name.strip())
        self._session.add(project)
        await self._session.flush()
        return project

    async def add_target(self, project_id: int, url: str) -> Target:
        base_url, hostname = normalize_target_url(url)
        existing = await self._session.scalar(
            select(Target).where(Target.project_id == project_id, Target.base_url == base_url)
        )
        if existing is not None:
            return existing
        target = Target(
            project_id=project_id,
            base_url=base_url,
            hostname=hostname,
            verification_token=generate_token(self._settings.verification_token_bytes),
        )
        self._session.add(target)
        await self._session.flush()
        return target

    async def get(self, target_id: int) -> Target:
        target = await self._session.get(Target, target_id)
        if target is None:
            raise TargetNotFoundError(target_id)
        return target

    async def verify(
        self, target_id: int, method: VerificationMethod, verifier: OwnershipVerifier
    ) -> Target:
        target = await self.get(target_id)
        result = await verifier.verify(
            method,
            base_url=target.base_url,
            hostname=target.hostname,
            token=target.verification_token,
        )
        if not result.ok:
            raise VerificationFailedError(result.detail)
        target.verified_at = utcnow()
        target.verification_method = result.method
        await self._session.flush()
        return target

    async def revoke(self, target_id: int) -> Target:
        target = await self.get(target_id)
        target.verified_at = None
        target.verification_method = None
        target.verification_token = generate_token(self._settings.verification_token_bytes)
        await self._session.flush()
        return target

    @staticmethod
    def require_verified(target: Target) -> None:
        if not target.is_verified:
            raise TargetNotVerifiedError(
                f"{target.base_url} has not proven ownership; verify it before scanning"
            )
