"""FastAPI application entry point (``fastapi run src/site_sentinel/api/app.py``)."""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, FastAPI
from pydantic import BaseModel

from site_sentinel import __version__
from site_sentinel.checks import default_registry
from site_sentinel.config import Settings, get_settings

__all__ = ["app"]

app = FastAPI(
    title="SiteSentinel",
    version=__version__,
    summary="Ownership-verified, passive web application security scanner.",
)

SettingsDep = Annotated[Settings, Depends(get_settings)]


class Health(BaseModel):
    status: str
    version: str
    environment: str


class CheckInfo(BaseModel):
    id: str
    name: str
    category: str
    description: str


@app.get("/healthz", tags=["meta"])
def healthz(settings: SettingsDep) -> Health:
    return Health(status="ok", version=__version__, environment=settings.environment)


@app.get("/api/v1/checks", tags=["checks"])
def list_checks() -> list[CheckInfo]:
    return [
        CheckInfo(id=c.id, name=c.name, category=c.category.value, description=c.description)
        for c in default_registry.all()
    ]
