"""Application entry point.

Local mode (default):  ``uvicorn app.main:app --reload``
Cloud mode (Cloud Run): ``ASSESS_MODE=cloud`` plus the settings documented in README.md; the
container runs ``gunicorn app.main:app -k uvicorn.workers.UvicornWorker`` on ``$PORT``.
"""
from __future__ import annotations

import logging
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.backends import CloudServices, build_backends
from app.config import Settings, get_settings
from app.principal import NotAuthenticated
from app.routers import assessment, dashboard, export, files, findings, notes, projects, results, rules
from app.security import BodySizeLimitMiddleware, SecurityHeadersMiddleware
from app.services.file_processing import FileProcessor
from app.utils import display_time, human_size

APP_DIR = Path(__file__).resolve().parent
log = logging.getLogger("assess")


def create_app(settings: Settings | None = None, cloud_services: CloudServices | None = None) -> FastAPI:
    settings = settings or get_settings()
    backends = build_backends(settings, cloud_services)

    app = FastAPI(title="Assessment Manager", version="1.1.0",
                  # No interactive API docs in cloud mode: nothing is exposed beyond the UI routes.
                  docs_url=None if settings.is_cloud else "/docs",
                  redoc_url=None if settings.is_cloud else "/redoc",
                  openapi_url=None if settings.is_cloud else "/openapi.json")
    app.state.settings = settings
    app.state.repo = backends.repo
    app.state.arepo = backends.arepo
    app.state.storage = backends.storage
    app.state.report_store = backends.report_store
    app.state.processor = FileProcessor()

    templates = Jinja2Templates(directory=str(APP_DIR / "templates"))
    templates.env.filters["filesize"] = human_size
    templates.env.filters["dt"] = display_time
    templates.env.globals["cloud_mode"] = settings.is_cloud
    app.state.templates = templates

    app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")

    router_deps = []
    if settings.is_cloud:
        from app.cloud.auth import AuthMiddleware, VerifyCache, build_router, csrf_protect
        cache = VerifyCache(60)
        router_deps = [Depends(csrf_protect)]
        app.include_router(build_router(settings, backends.verifier, cache))
        # Order: size limit first, then authentication for every non-public path.
        app.add_middleware(AuthMiddleware, settings=settings, verifier=backends.verifier, cache=cache)
        app.add_middleware(BodySizeLimitMiddleware, limit=settings.max_upload_bytes + 1024 * 1024)
    app.add_middleware(SecurityHeadersMiddleware, settings=settings)

    for module in (dashboard, projects, files, notes, results, export, assessment, findings, rules):
        app.include_router(module.router, dependencies=router_deps)

    @app.get("/health", tags=["system"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        return templates.TemplateResponse(
            request, "error.html",
            {"status_code": exc.status_code, "detail": exc.detail or "Something went wrong."},
            status_code=exc.status_code,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        return templates.TemplateResponse(
            request, "error.html",
            {"status_code": 422, "detail": "The request contained invalid input."},
            status_code=422,
        )

    @app.exception_handler(NotAuthenticated)
    async def not_authenticated(request: Request, exc: NotAuthenticated):
        return templates.TemplateResponse(request, "error.html",
                                          {"status_code": 401, "detail": "Authentication required."},
                                          status_code=401)

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        # Full details go to the server log (Cloud Logging); users never see a stack trace.
        log.error("unhandled error on %s %s: %s", request.method, request.url.path, type(exc).__name__,
                  exc_info=exc)
        return templates.TemplateResponse(request, "error.html",
                                          {"status_code": 500, "detail": "An unexpected error occurred."},
                                          status_code=500)

    return app


app = create_app()
