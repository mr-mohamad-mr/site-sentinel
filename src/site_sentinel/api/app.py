"""FastAPI application (``fastapi run src/site_sentinel/api/app.py``).

``create_app`` builds an app around explicit services (tests inject SQLite and fake
network collaborators); the module-level ``app`` builds its services from settings at
start-up, so importing this module never touches a database.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI, Request, Response

from site_sentinel import __version__
from site_sentinel.api.deps import AppServices, ServicesDep
from site_sentinel.api.errors import install_error_handlers
from site_sentinel.api.routes import auth, projects, scans, targets
from site_sentinel.api.schemas import CheckInfo, Health
from site_sentinel.checks import default_registry
from site_sentinel.config import get_settings
from site_sentinel.db.session import create_engine, create_session_factory

__all__ = ["app", "create_app"]

# Our own responses follow the advice the scanner gives (OWASP Secure Headers).
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
_API_CSP = "default-src 'none'; frame-ancestors 'none'"
_DOCS_PATHS = ("/docs", "/redoc")


async def security_headers(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    response = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    path = request.url.path
    if path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("Content-Security-Policy", _API_CSP)
    if not path.startswith(_DOCS_PATHS) and request.url.scheme == "https":
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


meta_router = APIRouter(tags=["meta"])


@meta_router.get("/healthz")
def healthz(services: ServicesDep) -> Health:
    return Health(status="ok", version=__version__, environment=services.settings.environment)


@meta_router.get("/api/v1/checks")
def list_checks() -> list[CheckInfo]:
    return [
        CheckInfo(id=c.id, name=c.name, category=c.category.value, description=c.description)
        for c in default_registry.all()
    ]


def create_app(services: AppServices | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if services is not None:
            app.state.services = services
            yield
            return
        settings = get_settings()
        engine = create_engine(settings.database_url)
        app.state.services = AppServices(settings=settings, sessions=create_session_factory(engine))
        try:
            yield
        finally:
            await engine.dispose()

    app = FastAPI(
        title="SiteSentinel",
        version=__version__,
        summary="Ownership-verified, passive web application security scanner.",
        description=(
            "REST v1. Authenticate with an API key (`X-API-Key` or `Authorization: Bearer`) "
            "or a dashboard session cookie plus `X-CSRF-Token` for unsafe methods. Errors use "
            'one envelope: `{"error": {"code", "message", "details"}}`.'
        ),
        lifespan=lifespan,
    )
    if services is not None:
        app.state.services = services
    install_error_handlers(app)
    app.middleware("http")(security_headers)
    for router in (meta_router, auth.router, projects.router, targets.router, scans.router):
        app.include_router(router)
    return app


app = create_app()
