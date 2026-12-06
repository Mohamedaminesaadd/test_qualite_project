"""FastAPI application: the multi-agent workflow over REST (/api/v1).

Long-running CrewAI work never runs in a request: ``POST /api/v1/scans`` stores the scan
and a job and returns ``202 Accepted``; a scan worker (separate process, or an embedded
thread for development and tests) executes it and records every status change, agent run
and artefact in PostgreSQL. Every state-changing request and every refused one is in the
hash-chained audit log.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import structlog
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from aisec_api.db.models import Role
from aisec_api.db.session import Database
from aisec_api.deps import request_id_for
from aisec_api.routers import insights, v1, zap
from aisec_api.security import audit
from aisec_api.security.auth import ensure_user, issue_token
from aisec_api.services.errors import ApiError
from aisec_api.services.targets import sync_registry
from aisec_api.settings import ApiSettings
from aisec_worker.config import Settings
from aisec_worker.enforcement import EnforcementViolation, TargetRegistry
from aisec_worker.errors import AISecError, ConfigurationError, UntrustedInputError
from aisec_worker.policy_files import find_policy_file

log = structlog.get_logger("aisec.api")


def create_app(
    *,
    api_settings: ApiSettings,
    settings: Settings,
    db: Database | None = None,
    zap_controller: Callable[[], Any] | None = None,
    active_scan_guard: Callable[[TargetRegistry], Any] | None = None,
    worker_factory: Callable[[Database], Any] | None = None,
    ollama_version: Callable[[], str] | None = None,
) -> FastAPI:
    registry_path = find_policy_file("lab-targets.yaml", settings.lab_targets_path)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        database = db or Database(api_settings.sqlalchemy_url())
        app.state.db = database
        from aisec_worker.zap.factory import (
            build_active_scan_guard,
            build_zap_controller,
            load_registry,
        )

        registry = load_registry(settings) if registry_path else TargetRegistry()
        app.state.registry, app.state.registry_path = registry, registry_path
        app.state.evaluation_dir = api_settings.evaluation_path()
        app.state.api_settings, app.state.settings = api_settings, settings
        app.state.zap_controller = zap_controller or (
            lambda: build_zap_controller(settings, registry=registry)
        )
        app.state.active_scan_guard = active_scan_guard or (
            lambda reg: build_active_scan_guard(settings, reg)
        )
        app.state.ollama_version = ollama_version or _ollama_version(settings)
        async with database.session() as s:
            synced = await sync_registry(s, registry_path, seed_demo=api_settings.seed_demo_target)
            token = api_settings.token()
            if token is not None:
                admin = await ensure_user(s, api_settings.bootstrap_admin, Role.ADMIN)
                await issue_token(s, admin, name="bootstrap", token=token.get_secret_value())
            await audit.record(
                s, actor="system", action="system.started", details={"targets": synced}
            )
            await s.commit()
        thread, stop = None, None
        if api_settings.scan_worker == "embedded":
            worker = (worker_factory or _default_worker(settings))(database)
            thread, stop = worker.start_thread()
        try:
            yield
        finally:
            if stop is not None and thread is not None:
                stop.set()  # the worker finishes its current job, then exits
                await run_in_threadpool(thread.join, 30)
            await database.dispose()

    app = FastAPI(
        title="AI-Assisted API Security Testing Platform",
        version="1.0.0",
        lifespan=lifespan,
        docs_url=None,  # the OpenAPI document stays at /openapi.json
        redoc_url=None,
    )

    @app.middleware("http")
    async def request_ids(request: Request, call_next):  # type: ignore[no-untyped-def]
        request.state.request_id = request_id_for(request)
        with structlog.contextvars.bound_contextvars(request_id=request.state.request_id):
            response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        # The user interface is same-origin, compiled, and needs no inline script or style.
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'"
        )
        return response

    def error(request: Request, status: int, code: str, message: str) -> JSONResponse:
        rid = getattr(request.state, "request_id", None)
        return JSONResponse(
            {"error": code, "message": message, "request_id": rid}, status_code=status
        )

    @app.exception_handler(ApiError)
    async def api_error(request: Request, exc: ApiError) -> JSONResponse:
        return error(request, exc.status_code, exc.code, exc.message)

    @app.exception_handler(AISecError)
    async def platform_error(request: Request, exc: AISecError) -> JSONResponse:
        if isinstance(exc, EnforcementViolation):
            return error(request, 403, exc.rule, exc.message)
        if isinstance(exc, UntrustedInputError):
            return error(request, 422, exc.code, exc.message)
        if isinstance(exc, ConfigurationError):
            return error(request, 503, exc.code, exc.message)
        if exc.code.startswith("zap_"):
            return error(request, 502, exc.code, exc.message)
        return error(request, 400, exc.code, exc.message)

    @app.exception_handler(IntegrityError)
    async def integrity(request: Request, exc: IntegrityError) -> JSONResponse:
        return error(request, 409, "conflict", "the request conflicts with existing data")

    @app.exception_handler(Exception)
    async def unexpected(request: Request, exc: Exception) -> JSONResponse:
        log.exception("api.unexpected_error", error=type(exc).__name__)
        return error(request, 500, "internal_error", "unexpected error; see the server log")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/ready")
    async def ready(request: Request) -> JSONResponse:
        checks: dict[str, Any] = {"database": await request.app.state.db.ping()}

        def zap_check() -> tuple[bool, str | None]:
            controller = request.app.state.zap_controller()
            try:
                h = controller.health()
                return h.reachable, h.mode
            finally:
                controller.close()

        try:
            checks["zap"], checks["zap_mode"] = await run_in_threadpool(zap_check)
        except Exception:
            checks["zap"], checks["zap_mode"] = False, None
        try:
            checks["ollama"] = await run_in_threadpool(request.app.state.ollama_version)
        except Exception:
            checks["ollama"] = None
        ok = bool(checks["database"] and checks["zap"])
        return JSONResponse({"ready": ok, "checks": checks}, status_code=200 if ok else 503)

    app.include_router(v1.router)
    app.include_router(zap.router)
    app.include_router(insights.router)
    _mount_frontend(app, api_settings.frontend_path())
    return app


def _mount_frontend(app: FastAPI, folder: Path | None) -> None:
    """Serve the compiled user interface (frontend/dist) with a single-page-app fallback."""
    if folder is None or not (folder / "index.html").is_file():
        return
    from fastapi.responses import FileResponse
    from fastapi.staticfiles import StaticFiles

    if (folder / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=folder / "assets"), name="assets")
    index = folder / "index.html"
    reserved = ("api/", "health", "ready", "openapi.json", "assets/")

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str) -> FileResponse:
        if path.startswith(reserved):
            from fastapi import HTTPException

            raise HTTPException(404)
        candidate = (folder / path).resolve()
        if path and candidate.is_file() and folder.resolve() in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(index)


def _ollama_version(settings: Settings) -> Callable[[], str]:
    def version() -> str:
        from aisec_worker.llm.ollama import OllamaClient

        client = OllamaClient(settings.ollama.base_url, timeout_s=3.0)
        try:
            return client.version()
        finally:
            client.close()

    return version


def _default_worker(settings: Settings) -> Callable[[Database], Any]:
    def make(database: Database) -> Any:
        from aisec_api.engine.worker import ScanWorker  # imports CrewAI: only in embedded mode

        return ScanWorker(database, settings=settings)

    return make
