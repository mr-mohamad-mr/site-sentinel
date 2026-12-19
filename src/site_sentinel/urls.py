"""Target URL normalisation. Rejects anything that is not a plain http(s) origin."""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

__all__ = ["InvalidTargetURLError", "normalize_target_url"]

_MAX_URL_LENGTH = 2048


class InvalidTargetURLError(ValueError):
    """Raised for URLs that SiteSentinel refuses to treat as a scan target."""


def normalize_target_url(raw: str) -> tuple[str, str]:
    """Return ``(base_url, hostname)``, e.g. ``("https://example.com", "example.com")``.

    Only the origin is kept: paths, queries and fragments are dropped because ownership is
    proven per host. Userinfo (``user:pass@``) is rejected so credentials never get stored.
    """
    value = raw.strip()
    if not value or len(value) > _MAX_URL_LENGTH:
        raise InvalidTargetURLError("URL is empty or too long")
    parts = urlsplit(value)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise InvalidTargetURLError("only http and https targets are supported")
    if parts.username is not None or parts.password is not None:
        raise InvalidTargetURLError("credentials in the URL are not allowed")
    hostname = (parts.hostname or "").rstrip(".").lower()
    if not hostname:
        raise InvalidTargetURLError("URL has no host")
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidTargetURLError("host is not a valid IDNA name") from exc
    try:
        port = parts.port
    except ValueError as exc:
        raise InvalidTargetURLError("invalid port") from exc
    default_port = 443 if scheme == "https" else 80
    host_for_netloc = f"[{hostname}]" if ":" in hostname else hostname
    netloc = host_for_netloc if port in (None, default_port) else f"{host_for_netloc}:{port}"
    return urlunsplit((scheme, netloc, "", "", "")), hostname
