"""Authentication (sessions, API keys) and project RBAC."""

from site_sentinel.auth.service import (
    AuthService,
    DuplicateUserError,
    LastOwnerError,
    SessionGrant,
    normalize_email,
)
from site_sentinel.auth.throttle import LoginThrottle

__all__ = [
    "AuthService",
    "DuplicateUserError",
    "LastOwnerError",
    "LoginThrottle",
    "SessionGrant",
    "normalize_email",
]
