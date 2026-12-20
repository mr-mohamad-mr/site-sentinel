"""Jinja2 environment and the HTML error page.

Auto-escaping is on for every template (Starlette's environment sets ``autoescape=True``);
templates never use ``|safe`` or build markup from strings, and a test enforces that.
This module imports nothing from ``site_sentinel.api`` so the API error handlers can use it.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

__all__ = ["STATIC_DIR", "TEMPLATE_DIR", "error_page", "render", "templates"]

_HERE = Path(__file__).parent
TEMPLATE_DIR = _HERE / "templates"
STATIC_DIR = _HERE / "static"

templates = Jinja2Templates(directory=str(TEMPLATE_DIR))
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _pretty(value: object) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, default=str)


def _when(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M UTC") if value is not None else "never"


templates.env.filters["pretty"] = _pretty
templates.env.filters["when"] = _when


def render(
    request: Request, name: str, context: dict[str, Any] | None = None, *, status_code: int = 200
) -> HTMLResponse:
    response = templates.TemplateResponse(request, name, context or {}, status_code=status_code)
    response.headers["Cache-Control"] = "no-store"
    return response


def error_page(request: Request, status_code: int, message: str) -> HTMLResponse:
    """A small standalone error page; needs no session."""
    title = {403: "Not allowed", 404: "Not found"}.get(status_code, "Something went wrong")
    return render(
        request,
        "error.html",
        {"status_code": status_code, "title": title, "message": message, "user": None},
        status_code=status_code,
    )
