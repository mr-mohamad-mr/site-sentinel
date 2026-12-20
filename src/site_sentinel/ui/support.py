"""UI session, CSRF, flash messages and form parsing.

* Session: the same ``sentinel_session`` cookie and server-side session as the REST API.
* CSRF: every POST must carry ``csrf_token`` (form field) or ``X-CSRF-Token`` (htmx) equal to
  the HMAC bound to the session token, *and* a same-origin ``Origin``/``Referer`` when the
  browser sends one. The login form uses a pre-session nonce cookie (login CSRF).
* Flash: a short-lived cookie signed with the server secret, so a message cannot be forged
  by a crafted link; it is escaped like everything else.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from typing import Annotated, Any
from urllib.parse import parse_qs, urlsplit

from fastapi import Depends, Request, Response
from fastapi.responses import RedirectResponse

from site_sentinel.api.deps import SESSION_COOKIE, AppServices, DbDep, ServicesDep
from site_sentinel.api.errors import ApiError
from site_sentinel.auth.credentials import csrf_token_for
from site_sentinel.auth.service import AuthService
from site_sentinel.db.models import User

__all__ = [
    "FLASH_COOKIE",
    "LOGIN_COOKIE",
    "FormData",
    "LoginRequiredError",
    "UiSession",
    "UiSessionDep",
    "flash_redirect",
    "pop_flash",
    "read_form",
    "redirect",
    "verify_login_csrf",
]

LOGIN_COOKIE = "sentinel_login"
FLASH_COOKIE = "sentinel_flash"
_MAX_FORM_BYTES = 64 * 1024
_FLASH_TTL = 60


class LoginRequiredError(Exception):
    """No valid session: the handler redirects to the sign-in page."""


@dataclass(frozen=True)
class UiSession:
    user: User
    token: str
    csrf: str


@dataclass(frozen=True)
class FormData:
    values: dict[str, str]

    def get(self, name: str, default: str = "") -> str:
        return self.values.get(name, default).strip()

    def int_or_none(self, name: str) -> int | None:
        raw = self.get(name)
        if not raw:
            return None
        try:
            value = int(raw)
        except ValueError:
            raise ApiError(422, "validation_error", f"{name} must be a whole number") from None
        return value


def redirect(url: str) -> RedirectResponse:
    # Only ever called with paths this app builds from integers and fixed segments.
    return RedirectResponse(url, status_code=303)


def _same_origin(request: Request) -> bool:
    expected = request.headers.get("host", "")
    for header in ("origin", "referer"):
        value = request.headers.get(header)
        if value:
            return urlsplit(value).netloc == expected
    return True  # non-browser client; the CSRF token still has to match


async def read_form(request: Request) -> FormData:
    body = await request.body()
    if len(body) > _MAX_FORM_BYTES:
        raise ApiError(422, "validation_error", "form is too large")
    parsed = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
    return FormData({k: v[-1] for k, v in parsed.items()})


async def ui_session(request: Request, db: DbDep, services: ServicesDep) -> UiSession:
    token = request.cookies.get(SESSION_COOKIE)
    user = await AuthService(db, services.settings).user_for_session(token) if token else None
    if user is None or token is None:
        raise LoginRequiredError
    csrf = csrf_token_for(token, services.settings.secret_key.get_secret_value())
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        if not _same_origin(request):
            raise ApiError(403, "csrf_failed", "cross-origin request refused")
        form = await read_form(request)
        presented = form.values.get("csrf_token") or request.headers.get("x-csrf-token", "")
        if not hmac.compare_digest(presented, csrf):
            raise ApiError(403, "csrf_failed", "the form expired; reload the page and try again")
    return UiSession(user=user, token=token, csrf=csrf)


UiSessionDep = Annotated[UiSession, Depends(ui_session)]


def verify_login_csrf(request: Request, form: FormData, services: AppServices) -> bool:
    nonce = request.cookies.get(LOGIN_COOKIE, "")
    if not nonce or not _same_origin(request):
        return False
    expected = csrf_token_for(nonce, services.settings.secret_key.get_secret_value())
    return hmac.compare_digest(form.values.get("csrf_token", ""), expected)


# ------------------------------------------------------------------------- flash
def _sign(payload: str, secret: str) -> str:
    return hmac.new(secret.encode(), b"flash:" + payload.encode(), hashlib.sha256).hexdigest()


def flash_redirect(
    url: str, services: AppServices, text: str, *, kind: str = "success"
) -> RedirectResponse:
    payload = base64.urlsafe_b64encode(
        json.dumps({"k": kind, "t": text[:300], "n": secrets.token_hex(4)}).encode()
    ).decode()
    signature = _sign(payload, services.settings.secret_key.get_secret_value())
    response = redirect(url)
    response.set_cookie(
        FLASH_COOKIE,
        f"{payload}.{signature}",
        max_age=_FLASH_TTL,
        httponly=True,
        secure=services.settings.session_cookie_secure,
        samesite="lax",
        path="/ui",
    )
    return response


def pop_flash(request: Request, services: AppServices) -> dict[str, Any] | None:
    """Read and verify the flash cookie. The caller must delete it on its response."""
    raw = request.cookies.get(FLASH_COOKIE)
    if not raw or "." not in raw:
        return None
    payload, _, signature = raw.rpartition(".")
    expected = _sign(payload, services.settings.secret_key.get_secret_value())
    if not hmac.compare_digest(signature, expected):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(payload.encode()))
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("k") not in {"success", "error"}:
        return None
    return {"kind": data["k"], "text": str(data.get("t", ""))}


def clear_flash(response: Response) -> None:
    response.delete_cookie(FLASH_COOKIE, path="/ui")
