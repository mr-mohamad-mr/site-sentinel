"""Users, sessions, API keys and project roles (RBAC)."""

from __future__ import annotations

import asyncio
import hmac
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from site_sentinel.auth.credentials import (
    hash_password,
    hash_token,
    new_api_key,
    new_session_token,
    split_api_key,
    validate_password,
    verify_password,
)
from site_sentinel.config import Settings
from site_sentinel.db.base import utcnow
from site_sentinel.db.models import ApiKey, AuthSession, ProjectMember, User
from site_sentinel.domain import Role

__all__ = [
    "AuthService",
    "DuplicateUserError",
    "LastOwnerError",
    "SessionGrant",
    "normalize_email",
]

# A real hash of a random password: login for an unknown e-mail still pays the scrypt cost,
# so response time does not reveal which accounts exist.
_DUMMY_HASH = hash_password("timing-equaliser-not-a-real-password")


class DuplicateUserError(ValueError):
    pass


class LastOwnerError(ValueError):
    """A project must always keep at least one owner."""


def normalize_email(email: str) -> str:
    value = email.strip().lower()
    local, _, domain = value.partition("@")
    if not local or "." not in domain or len(value) > 254:  # noqa: PLR2004
        raise ValueError("invalid e-mail address")
    return value


@dataclass(frozen=True, slots=True)
class SessionGrant:
    token: str  # goes into the cookie; never stored
    session: AuthSession


class AuthService:
    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self._db = session
        self._settings = settings

    # ------------------------------------------------------------------ users
    async def create_user(self, email: str, password: str) -> User:
        address = normalize_email(email)
        validate_password(password)
        if await self._db.scalar(select(User.id).where(User.email == address)) is not None:
            raise DuplicateUserError(address)
        user = User(email=address, password_hash=await asyncio.to_thread(hash_password, password))
        self._db.add(user)
        await self._db.flush()
        return user

    async def get_user_by_email(self, email: str) -> User | None:
        try:
            address = normalize_email(email)
        except ValueError:
            return None
        return await self._db.scalar(select(User).where(User.email == address))

    async def authenticate(self, email: str, password: str) -> User | None:
        user = await self.get_user_by_email(email)
        stored = user.password_hash if user is not None else _DUMMY_HASH
        ok = await asyncio.to_thread(verify_password, password, stored)
        if user is None or not ok or not user.is_active:
            return None
        return user

    # --------------------------------------------------------------- sessions
    async def create_session(self, user: User) -> SessionGrant:
        token = new_session_token()
        record = AuthSession(
            user_id=user.id,
            token_hash=hash_token(token),
            expires_at=utcnow() + timedelta(hours=self._settings.session_ttl_hours),
        )
        self._db.add(record)
        await self._db.flush()
        return SessionGrant(token=token, session=record)

    async def user_for_session(self, token: str) -> User | None:
        record = await self._db.scalar(
            select(AuthSession).where(AuthSession.token_hash == hash_token(token))
        )
        if record is None or record.revoked_at is not None or record.expires_at <= utcnow():
            return None
        user = await self._db.get(User, record.user_id)
        return user if user is not None and user.is_active else None

    async def revoke_session(self, token: str) -> None:
        record = await self._db.scalar(
            select(AuthSession).where(AuthSession.token_hash == hash_token(token))
        )
        if record is not None and record.revoked_at is None:
            record.revoked_at = utcnow()
            await self._db.flush()

    # --------------------------------------------------------------- API keys
    async def create_api_key(self, user: User, name: str) -> tuple[str, ApiKey]:
        fresh = new_api_key()
        record = ApiKey(
            user_id=user.id, name=name.strip()[:100], prefix=fresh.prefix, key_hash=fresh.key_hash
        )
        self._db.add(record)
        await self._db.flush()
        return fresh.key, record

    async def user_for_api_key(self, key: str) -> User | None:
        prefix = split_api_key(key)
        if prefix is None:
            return None
        record = await self._db.scalar(select(ApiKey).where(ApiKey.prefix == prefix))
        if record is None or record.revoked_at is not None:
            return None
        if not hmac.compare_digest(record.key_hash, hash_token(key.strip())):
            return None
        user = await self._db.get(User, record.user_id)
        if user is None or not user.is_active:
            return None
        record.last_used_at = utcnow()
        await self._db.flush()
        return user

    async def list_api_keys(self, user: User) -> list[ApiKey]:
        rows = await self._db.scalars(
            select(ApiKey).where(ApiKey.user_id == user.id).order_by(ApiKey.id)
        )
        return list(rows)

    async def revoke_api_key(self, user: User, key_id: int) -> bool:
        record = await self._db.get(ApiKey, key_id)
        # Scoped to the caller: another user's key id behaves like a missing one.
        if record is None or record.user_id != user.id:
            return False
        if record.revoked_at is None:
            record.revoked_at = utcnow()
            await self._db.flush()
        return True

    # ------------------------------------------------------------------- RBAC
    async def role_in(self, user_id: int, project_id: int) -> Role | None:
        return await self._db.scalar(
            select(ProjectMember.role).where(
                ProjectMember.user_id == user_id, ProjectMember.project_id == project_id
            )
        )

    async def set_role(self, project_id: int, user_id: int, role: Role) -> ProjectMember:
        member = await self._db.scalar(
            select(ProjectMember).where(
                ProjectMember.user_id == user_id, ProjectMember.project_id == project_id
            )
        )
        if member is None:
            member = ProjectMember(project_id=project_id, user_id=user_id, role=role)
            self._db.add(member)
        else:
            if member.role is Role.OWNER and role is not Role.OWNER:
                await self._ensure_other_owner(project_id, user_id)
            member.role = role
        await self._db.flush()
        return member

    async def remove_member(self, project_id: int, user_id: int) -> bool:
        member = await self._db.scalar(
            select(ProjectMember).where(
                ProjectMember.user_id == user_id, ProjectMember.project_id == project_id
            )
        )
        if member is None:
            return False
        if member.role is Role.OWNER:
            await self._ensure_other_owner(project_id, user_id)
        await self._db.delete(member)
        await self._db.flush()
        return True

    async def _ensure_other_owner(self, project_id: int, user_id: int) -> None:
        other = await self._db.scalar(
            select(ProjectMember.id).where(
                ProjectMember.project_id == project_id,
                ProjectMember.role == Role.OWNER,
                ProjectMember.user_id != user_id,
            )
        )
        if other is None:
            raise LastOwnerError("a project needs at least one owner")
