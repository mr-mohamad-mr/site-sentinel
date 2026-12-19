"""Built-in checks. Importing this package registers them in ``default_registry``."""

from site_sentinel.checks import cookies, headers, tls
from site_sentinel.checks.base import Check
from site_sentinel.checks.registry import CheckRegistry, default_registry

__all__ = ["Check", "CheckRegistry", "cookies", "default_registry", "headers", "tls"]
