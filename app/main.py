"""
CyberGuard application entry point.

Run it with:   uvicorn app.main:app --reload
Then open:     http://127.0.0.1:8000
API docs:      http://127.0.0.1:8000/docs   (development only)

This file wires everything together: middleware, static files, routers and error pages.
It contains no business logic itself.
"""

import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import OperationalError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.config import BASE_DIR, get_settings
from app.database import SessionLocal
from app.dependencies import MaintenanceMode, PasswordChangeRequired, maintenance_gate
from app.academy.content import ContentError, sync_academy
from app.cgos.machines import MachineError, sync_machines
from app.routers import pages, sandbox_pages
from app.routers.api import academy as academy_api
from app.routers.api import admin as admin_api
from app.routers.api import auth as auth_api
from app.routers.api import alerts as alerts_api
from app.routers.api import lab as lab_api
from app.routers.api import reports as reports_api
from app.routers.api import ml as ml_api
from app.routers.api import player as player_api
from app.routers.api import system as system_api
from app.routers.api import terminal as terminal_api
from app.routers import ws_terminal
from app.security.headers import SecurityHeadersMiddleware
from app.services.metrics import RequestMetricsMiddleware
from app.templating import render

logger = logging.getLogger("cyberguard")

ERROR_TEXT = {
    403: ("Access denied", "You do not have permission to open this page."),
    404: ("Page not found", "This page does not exist, or it has moved."),
    500: ("Something went wrong", "An unexpected error happened. It has been logged."),
}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Runs once when the server starts: load content files (lessons, machines) into the database."""
    from app.logging_setup import setup as setup_logging
    try:
        with SessionLocal() as db:
            from app.services import settings_service
            setup_logging(str(settings_service.get(db, "log_level")))
            sync_academy(db)
            sync_machines(db)
            from app.services.lab_service import stale_cleanup
            stale_cleanup(db)  # simulations cut off by a server stop are marked terminated
        import os
        if not os.environ.get("CG_DISABLE_SCHEDULER"):  # tests switch the background scheduler off
            from app.services.report_service import Scheduler
            Scheduler(SessionLocal).start()
        logger.info("CyberGuard started")
    except OperationalError:
        setup_logging()
        logger.warning("Database tables are missing. Run:  alembic upgrade head")
    except ContentError as error:
        logger.error("Academy content problem: %s", error)
    except MachineError as error:
        logger.error("CyberGuard Terminal machine problem: %s", error)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        lifespan=lifespan,
        title="CyberGuard API",
        version="0.1.0",
        # Interactive API docs only in development; never expose them in production.
        docs_url="/docs" if settings.is_development else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.is_development else None,
        dependencies=[Depends(maintenance_gate)],
    )

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestMetricsMiddleware)  # outermost: times everything below it
    # Pages link to /static/v-<version>/... (see templating.ASSET_VERSION). A new version
    # is a new address, so browsers can never reuse an old copy of our JavaScript or CSS
    # after an update. Any version is accepted, so an old open tab still loads.
    static_files = StaticFiles(directory=BASE_DIR / "app" / "static")
    app.mount("/static/v-{version}", static_files, name="static_versioned")
    app.mount("/static", static_files, name="static")

    app.include_router(pages.router)
    app.include_router(auth_api.router)
    app.include_router(player_api.router)
    app.include_router(ml_api.router)
    app.include_router(lab_api.router)
    app.include_router(alerts_api.router)
    app.include_router(reports_api.router)
    app.include_router(academy_api.router)
    app.include_router(terminal_api.router)
    app.include_router(ws_terminal.router)
    app.include_router(sandbox_pages.router)
    app.include_router(system_api.router)
    app.include_router(admin_api.router)

    _register_error_handlers(app)
    return app


def _wants_json(request: Request) -> bool:
    return request.url.path.startswith("/api")


def _register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(PasswordChangeRequired)
    async def password_change_required(request: Request, _exc: PasswordChangeRequired):
        if _wants_json(request):
            return JSONResponse({"detail": "Choose a new password first: your administrator "
                                           "gave you a temporary one."}, status_code=403)
        return RedirectResponse("/account?change=required", status_code=303)

    @app.exception_handler(MaintenanceMode)
    async def maintenance(request: Request, exc: MaintenanceMode):
        headers = {"Retry-After": "300"}
        if _wants_json(request):
            return JSONResponse({"detail": exc.message, "maintenance": True}, status_code=503, headers=headers)
        response = render(request, "errors/error.html", status_code=503, code=503,
                          title="Down for maintenance", text=exc.message, maintenance=True)
        response.headers.update(headers)
        return response

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        if _wants_json(request):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code,
                                headers=getattr(exc, "headers", None))
        title, text = ERROR_TEXT.get(exc.status_code, ("Error", str(exc.detail)))
        return render(request, "errors/error.html", status_code=exc.status_code,
                      code=exc.status_code, title=title, text=text)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        # Turn Pydantic's technical errors into one friendly sentence plus the full list.
        errors = [
            {"field": ".".join(str(p) for p in e["loc"][1:]),
             "message": str(e["msg"]).removeprefix("Value error, ")}
            for e in exc.errors()
        ]
        first = errors[0]["message"] if errors else "Invalid input."
        return JSONResponse({"detail": first, "errors": errors}, status_code=422)

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        # Never show stack traces to users: they can reveal file paths and code.
        # Uvicorn still prints the full error in your terminal for debugging.
        if _wants_json(request):
            return JSONResponse({"detail": "Internal server error."}, status_code=500)
        title, text = ERROR_TEXT[500]
        return render(request, "errors/error.html", status_code=500, code=500,
                      title=title, text=text)


app = create_app()
