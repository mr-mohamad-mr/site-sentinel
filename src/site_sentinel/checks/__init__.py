"""Built-in checks. Importing this package registers them in ``default_registry``."""

from site_sentinel.checks import (
    configuration,
    content,
    cookies,
    cors,
    disclosure,
    dns,
    headers,
    jslibs,
    tls,
)
from site_sentinel.checks.base import Check
from site_sentinel.checks.registry import CheckRegistry, default_registry

__all__ = [
    "Check",
    "CheckRegistry",
    "configuration",
    "content",
    "cookies",
    "cors",
    "default_registry",
    "disclosure",
    "dns",
    "headers",
    "jslibs",
    "tls",
]
