"""Sign-in, sign-out, current user and API keys."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Path, Request, Response, status

from site_sentinel.api.deps import ERROR_RESPONSES, SESSION_COOKIE, DbDep, PrincipalDep, ServicesDep
from site_sentinel.api.errors import ApiError
from site_sentinel.api.schemas import (
    ApiKeyCreated,
    ApiKeyIn,
    ApiKeyOut,
    LoginIn,
    LoginOut,
    MeOut,
    RegisterIn,
    UserOut,
)
from site_sentinel.auth.credentials import WeakPasswordError, csrf_token_for
from site_sentinel.auth.service import AuthService, DuplicateUserError

router = APIRouter(prefix="/api/v1", tags=["auth"], responses=ERROR_RESPONSES)


def _throttle_key(request: Request, email: str) -> str:
    client = request.client.host if request.client else "unknown"
    return f"{client}|{email.strip().lower()}"


@router.post("/auth/login")
async def login(
    body: LoginIn, request: Request, response: Response, db: DbDep, services: ServicesDep
) -> LoginOut:
    key = _throttle_key(request, body.email)
    wait = services.login_throttle.retry_after(key)
    if wait > 0:
        raise ApiError(
            429,
            "too_many_requests",
            "too many failed sign-in attempts; try again later",
            headers={"Retry-After": str(int(wait) + 1)},
        )
    auth = AuthService(db, services.settings)
    user = await auth.authenticate(body.email, body.password)
    if user is None:
        services.login_throttle.record_failure(key)
        raise ApiError(401, "invalid_credentials", "e-mail or password is incorrect")
    services.login_throttle.reset(key)
    grant = await auth.create_session(user)
    settings = services.settings
    response.set_cookie(
        SESSION_COOKIE,
        grant.token,
        max_age=settings.session_ttl_hours * 3600,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
        path="/",
    )
    return LoginOut(
        user=UserOut.model_validate(user),
        csrf_token=csrf_token_for(grant.token, settings.secret_key.get_secret_value()),
        expires_at=grant.session.expires_at,
    )


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    principal: PrincipalDep, response: Response, db: DbDep, services: ServicesDep
) -> None:
    if principal.session_token is not None:
        await AuthService(db, services.settings).revoke_session(principal.session_token)
    response.delete_cookie(SESSION_COOKIE, path="/")


@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
async def register(body: RegisterIn, db: DbDep, services: ServicesDep) -> UserOut:
    if not services.settings.allow_registration:
        raise ApiError(403, "registration_disabled", "ask an administrator for an account")
    try:
        user = await AuthService(db, services.settings).create_user(body.email, body.password)
    except DuplicateUserError:
        raise ApiError(409, "conflict", "an account with this e-mail already exists") from None
    except (WeakPasswordError, ValueError) as exc:
        raise ApiError(422, "validation_error", str(exc)) from None
    return UserOut.model_validate(user)


@router.get("/auth/me")
async def me(principal: PrincipalDep) -> MeOut:
    return MeOut(user=UserOut.model_validate(principal.user), authenticated_via=principal.via)


@router.get("/api-keys")
async def list_keys(principal: PrincipalDep, db: DbDep, services: ServicesDep) -> list[ApiKeyOut]:
    keys = await AuthService(db, services.settings).list_api_keys(principal.user)
    return [ApiKeyOut.model_validate(k) for k in keys]


@router.post("/api-keys", status_code=status.HTTP_201_CREATED)
async def create_key(
    body: ApiKeyIn, principal: PrincipalDep, db: DbDep, services: ServicesDep
) -> ApiKeyCreated:
    key, record = await AuthService(db, services.settings).create_api_key(principal.user, body.name)
    return ApiKeyCreated.model_validate(
        {**ApiKeyOut.model_validate(record).model_dump(), "key": key}
    )


@router.delete("/api-keys/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_key(
    key_id: Annotated[int, Path(ge=1)], principal: PrincipalDep, db: DbDep, services: ServicesDep
) -> None:
    if not await AuthService(db, services.settings).revoke_api_key(principal.user, key_id):
        raise ApiError(404, "not_found", "API key not found")
