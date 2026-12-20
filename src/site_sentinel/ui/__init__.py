"""Server-rendered dashboard (Jinja2 + htmx). Mounted under ``/ui``; see ``ui.views``."""

from __future__ import annotations

from site_sentinel.ui.views import router

__all__ = ["router"]
