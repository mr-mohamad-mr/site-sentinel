"""Idempotent seed for the demo stack: a user, a project and the verified demo target."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from sqlalchemy import select

from site_sentinel.auth.service import AuthService
from site_sentinel.db.models import Project, User
from site_sentinel.domain import Role, VerificationMethod
from site_sentinel.targets.service import (
    TargetService,
    VerificationFailedError,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from site_sentinel.config import Settings
    from site_sentinel.verification.service import OwnershipVerifier

__all__ = ["DEMO_PROJECT_NAME", "SeedResult", "seed_demo"]

DEMO_PROJECT_NAME = "Demo project"


@dataclass(frozen=True, slots=True)
class SeedResult:
    user_email: str
    user_created: bool
    project_id: int
    target_id: int
    target_url: str
    verified: bool
    detail: str


async def seed_demo(  # noqa: PLR0913 - each input is a distinct, named seed parameter
    sessions: async_sessionmaker[AsyncSession],
    settings: Settings,
    *,
    email: str,
    password: str,
    target_url: str,
    token: str,
    verifier: OwnershipVerifier | None,
) -> SeedResult:
    """Create the demo user/project/target if missing, then try to verify the target.

    Running it twice changes nothing. Verification uses the well-known-file method, so the
    target must serve ``/.well-known/sitesentinel-<token>.txt``; a failure is reported, not
    hidden, and leaves the target unverified (so it cannot be scanned).
    """
    async with sessions() as session, session.begin():
        auth = AuthService(session, settings)
        user = await auth.get_user_by_email(email)
        created = user is None
        if user is None:
            user = await auth.create_user(email, password)
        project = await session.scalar(select(Project).where(Project.name == DEMO_PROJECT_NAME))
        targets = TargetService(session, settings)
        if project is None:
            project = await targets.create_project(DEMO_PROJECT_NAME)
        await _ensure_owner(auth, project.id, user)
        target = await targets.add_target(project.id, target_url)
        target.verification_token = token
        verified, detail = target.is_verified, "already verified"
        if not verified and verifier is not None:
            try:
                await targets.verify(target.id, VerificationMethod.WELL_KNOWN_FILE, verifier)
            except VerificationFailedError as exc:
                detail = f"not verified: {exc}"
            else:
                verified, detail = True, "verified by the well-known file"
        elif not verified:
            detail = "not verified (no verifier)"
        return SeedResult(
            user_email=user.email,
            user_created=created,
            project_id=project.id,
            target_id=target.id,
            target_url=target.base_url,
            verified=verified,
            detail=detail,
        )


async def _ensure_owner(auth: AuthService, project_id: int, user: User) -> None:
    if await auth.role_in(user.id, project_id) is None:
        await auth.set_role(project_id, user.id, Role.OWNER)
