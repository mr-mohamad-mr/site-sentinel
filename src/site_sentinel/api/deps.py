"""Request-scoped dependencies: services, DB sessions, authentication, CSRF and RBAC.

Authentication is the default for every ``/api/v1`` route except the explicitly public
ones (health, check catalogue, login). Credentials, in order:

1. ``X-API-Key: ss_...`` or ``Authorization: Bearer ss_...`` (CI, scripts);
2. the ``sentinel_session`` cookie (dashboard). Cookie-authenticated unsafe requests must
   also send ``X-CSRF-Token`` (HMAC of the session token), since cookies are ambient.

RBAC: non-members get 404 for a project's resources (no existence oracle); members whose
role is too low get 403.
"""

from __future__ import annotations

import hmac
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

from fastapi import Depends, Request, Response, Security
from fastapi.security import APIKeyCookie, APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from site_sentinel.api.errors import ApiError
from site_sentinel.api.schemas import ErrorEnvelope
from site_sentinel.auth.credentials import csrf_token_for
from site_sentinel.auth.service import AuthService
from site_sentinel.auth.throttle import LoginThrottle
from site_sentinel.config import Settings
from site_sentinel.db.models import Scan, Target, User
from site_sentinel.domain import Role
from site_sentinel.engine.http import PoliteClient
from site_sentinel.verification.service import TxtLookup, dnspython_txt_lookup

__all__ = [
    "ERROR_RESPONSES",
    "SESSION_COOKIE",
    "AppServices",
    "DbDep",
    "Principal",
    "PrincipalDep",
    "ServicesDep",
    "require_project_role",
    "require_scan",
    "require_target",
    "set_session_cookie",
]

SESSION_COOKIE = "sentinel_session"
# Documented on every authenticated router (openapi-spec-generation: document all errors).
ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    code: {"model": ErrorEnvelope, "description": text}
    for code, text in (
        (401, "Missing, invalid or expired credentials"),
        (403, "Authenticated but not allowed (role too low, CSRF token missing)"),
        (404, "Not found, or not visible to you"),
        (422, "Validation error, with field details"),
    )
}
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_ROLE_RANK = {Role.VIEWER: 0, Role.OWNER: 1}


@dataclass
class AppServices:
    settings: Settings
    sessions: async_sessionmaker[AsyncSession]
    client_factory: Callable[[Settings], PoliteClient] = PoliteClient
    txt_lookup: TxtLookup = dnspython_txt_lookup
    login_throttle: LoginThrottle = field(init=False)

    def __post_init__(self) -> None:
        self.login_throttle = LoginThrottle(self.settings.login_attempts_per_minute)


def get_services(request: Request) -> AppServices:
    services: AppServices = request.app.state.services
    return services


ServicesDep = Annotated[AppServices, Depends(get_services)]


async def get_db(services: ServicesDep) -> AsyncIterator[AsyncSession]:
    """One transaction per request: committed on success, rolled back on any error."""
    async with services.sessions() as session:
        try:
            yield session
            await session.commit()
        except BaseException:
            await session.rollback()
            raise


# scope="function": commit/rollback happens before the response is sent, so a client never
# sees a 2xx for a write that later fails to commit.
DbDep = Annotated[AsyncSession, Depends(get_db, scope="function")]


@dataclass(frozen=True)
class Principal:
    user: User
    via: Literal["api_key", "session"]
    session_token: str | None = None


# Declared as security schemes so the OpenAPI document lists every way to authenticate.
_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False, description="API key (ss_...)")
_bearer = HTTPBearer(auto_error=False, description="API key sent as a bearer token")
_session_cookie = APIKeyCookie(
    name=SESSION_COOKIE, auto_error=False, description="Dashboard session (+ X-CSRF-Token)"
)


async def current_principal(  # noqa: PLR0913 - one parameter per credential source
    request: Request,
    *,
    db: DbDep,
    services: ServicesDep,
    header_key: Annotated[str | None, Security(_api_key_header)],
    bearer: Annotated[HTTPAuthorizationCredentials | None, Security(_bearer)],
    token: Annotated[str | None, Security(_session_cookie)],
) -> Principal:
    auth = AuthService(db, services.settings)
    key = header_key or (bearer.credentials if bearer is not None else None)
    if key is not None:
        user = await auth.user_for_api_key(key)
        if user is None:
            raise ApiError(401, "invalid_credentials", "API key is invalid or revoked")
        return Principal(user=user, via="api_key")
    if not token:
        raise ApiError(401, "not_authenticated", "send an API key or sign in")
    user = await auth.user_for_session(token)
    if user is None:
        raise ApiError(401, "session_expired", "session is invalid or expired; sign in again")
    if request.method not in _SAFE_METHODS:
        expected = csrf_token_for(token, services.settings.secret_key.get_secret_value())
        presented = request.headers.get("x-csrf-token", "")
        if not hmac.compare_digest(presented, expected):
            raise ApiError(403, "csrf_failed", "missing or invalid X-CSRF-Token header")
    return Principal(user=user, via="session", session_token=token)


PrincipalDep = Annotated[Principal, Depends(current_principal)]


async def require_project_role(
    db: AsyncSession, services: AppServices, user: User, project_id: int, minimum: Role
) -> Role:
    role = await AuthService(db, services.settings).role_in(user.id, project_id)
    if role is None:
        raise ApiError(404, "not_found", "project not found")
    if _ROLE_RANK[role] < _ROLE_RANK[minimum]:
        raise ApiError(403, "forbidden", f"this action needs the {minimum.value} role")
    return role


async def require_target(
    db: AsyncSession, services: AppServices, user: User, target_id: int, minimum: Role
) -> tuple[Target, Role]:
    target = await db.get(Target, target_id)
    if target is None:
        raise ApiError(404, "not_found", "target not found")
    try:
        role = await require_project_role(db, services, user, target.project_id, minimum)
    except ApiError as exc:
        if exc.status_code == 404:  # noqa: PLR2004
            raise ApiError(404, "not_found", "target not found") from None
        raise
    return target, role


async def require_scan(
    db: AsyncSession, services: AppServices, user: User, scan_id: int, minimum: Role
) -> tuple[Scan, Target, Role]:
    scan = await db.get(Scan, scan_id)
    if scan is None:
        raise ApiError(404, "not_found", "scan not found")
    try:
        target, role = await require_target(db, services, user, scan.target_id, minimum)
    except ApiError as exc:
        if exc.status_code == 404:  # noqa: PLR2004
            raise ApiError(404, "not_found", "scan not found") from None
        raise
    return scan, target, role


def set_session_cookie(response: Response, settings: Settings, token: str) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=settings.session_ttl_hours * 3600,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
        path="/",
    )
