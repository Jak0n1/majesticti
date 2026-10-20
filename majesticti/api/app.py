"""FastAPI application factory.

Run:  uvicorn majesticti.api:create_app --factory   (or `mti serve`)
Docs: /docs (OpenAPI, TZ F-API-2)
"""

import asyncio
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from datetime import timedelta
from urllib.parse import quote

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from majesticti import __version__
from majesticti.api.deps import AppContext, LoginRequiredError, may_send_body
from majesticti.api.routes import public_router, router
from majesticti.api.runs import RunRegistry
from majesticti.auth import AuthRepo, LoginLimiter
from majesticti.config import Settings
from majesticti.connectors import build_connectors
from majesticti.connectors.base import Connector
from majesticti.core.allowlist import Allowlist
from majesticti.core.extract import InputTooLargeError
from majesticti.core.http import build_client
from majesticti.core.orchestrator import Orchestrator
from majesticti.db.engine import make_engine, make_sessionmaker, upgrade
from majesticti.db.repo import HistoryRepo, ReferenceRepo, SqlCache, SqlQuota
from majesticti.log import setup_logging
from majesticti.maintenance import housekeeping_loop
from majesticti.reference import reference_loop
from majesticti.reports import ReportRepo, ReportsConnector
from majesticti.service import CheckService
from majesticti.web.routes import router as web_router
from majesticti.web.security import SecurityMiddleware


def create_app(
    settings: Settings | None = None,
    *,
    connectors: Sequence[Connector] | None = None,
    with_reports: bool | None = None,
) -> FastAPI:
    """`connectors` overrides the discovered ones (tests); the "reports" source is added to
    discovered connectors, and to explicit ones only with `with_reports=True`."""
    settings = settings or Settings()
    if with_reports is None:
        with_reports = connectors is None

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        setup_logging(settings.log_level, settings.secret_values())
        await upgrade(settings.database_url)
        engine = make_engine(settings.database_url)
        sessions = make_sessionmaker(engine)
        allowlist = (
            Allowlist.from_yaml(settings.allowlist_path) if settings.allowlist_path else None
        )
        reports = ReportRepo(sessions)
        reference = ReferenceRepo(sessions)
        built = list(connectors) if connectors is not None else build_connectors(settings)
        if with_reports and "reports" not in settings.disabled_sources:
            built.append(ReportsConnector(reports))
        registry = RunRegistry()
        try:
            async with build_client(
                timeout=settings.source_timeout, proxy=settings.proxy
            ) as client:
                cache, quota, history = (
                    SqlCache(sessions),
                    SqlQuota(sessions),
                    HistoryRepo(sessions),
                )
                orchestrator = Orchestrator(built, client, cache, quota, settings.source_timeout)
                app.state.ctx = AppContext(
                    settings=settings,
                    connectors=built,
                    service=CheckService(
                        orchestrator,
                        history,
                        allowlist=allowlist,
                        max_iocs=settings.max_iocs_per_check,
                        history_enabled=settings.history_enabled,
                    ),
                    registry=registry,
                    history=history,
                    cache=cache,
                    quota=quota,
                    sessions=sessions,
                    auth=AuthRepo(
                        sessions,
                        session_ttl=timedelta(hours=settings.session_hours),
                        token_days=settings.api_token_days,
                    ),
                    limiter=LoginLimiter(),
                    reports=reports,
                    reference=reference,
                )
                background = [
                    asyncio.create_task(
                        housekeeping_loop(history, cache, history_days=settings.history_days)
                    ),
                    asyncio.create_task(
                        reference_loop(
                            reference,
                            client,
                            directory=settings.reference_dir,
                            download=settings.reference_update,
                        )
                    ),
                ]
                try:
                    yield
                finally:
                    for task in background:
                        task.cancel()
                    await asyncio.gather(*background, return_exceptions=True)
                    await registry.aclose()  # before the HTTP client closes
        finally:
            await engine.dispose()

    app = FastAPI(
        title="MajesticTI",
        version=__version__,
        description="Портал «одного окна» для проверки индикаторов компрометации",
        lifespan=lifespan,
        # Swagger UI runs CDN scripts in the portal's origin (no CSP there): only on request.
        docs_url="/docs" if settings.api_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.api_docs else None,
    )
    app.include_router(public_router)
    app.include_router(router)
    app.include_router(web_router)
    app.mount("/static", StaticFiles(packages=[("majesticti.web", "static")]), name="static")
    app.add_middleware(
        SecurityMiddleware, allowed_hosts=settings.allowed_hosts, authenticate=may_send_body
    )

    @app.exception_handler(InputTooLargeError)
    async def _too_large(_: Request, exc: InputTooLargeError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=status.HTTP_413_CONTENT_TOO_LARGE)

    @app.exception_handler(LoginRequiredError)
    async def _login(request: Request, _: LoginRequiredError) -> RedirectResponse:
        target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        return RedirectResponse(f"/login?next={quote(target)}", status_code=303)

    return app
