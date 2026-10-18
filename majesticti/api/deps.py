"""Application state shared by the routes (built once in the app lifespan) and the
authentication dependencies."""

from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status

from majesticti.api.runs import RunRegistry
from majesticti.auth import AuthRepo, CurrentUser, LoginLimiter
from majesticti.config import Settings
from majesticti.connectors.base import Connector
from majesticti.db.repo import HistoryRepo, Sessions, SqlCache, SqlQuota
from majesticti.reports import ReportRepo
from majesticti.service import CheckService

SESSION_COOKIE = "mti_session"


@dataclass(frozen=True)
class AppContext:
    settings: Settings
    connectors: list[Connector]  # every built connector, configured or not
    service: CheckService
    registry: RunRegistry
    history: HistoryRepo  # read even when MTI_HISTORY_ENABLED=false (older checks)
    cache: SqlCache
    quota: SqlQuota
    sessions: Sessions
    auth: AuthRepo
    limiter: LoginLimiter
    reports: ReportRepo


def get_ctx(request: Request) -> AppContext:
    ctx: AppContext = request.app.state.ctx
    return ctx


Ctx = Annotated[AppContext, Depends(get_ctx)]


class LoginRequiredError(Exception):
    """A page needs a logged-in user; the app answers with a redirect to /login."""


async def current_user(request: Request, ctx: Ctx) -> CurrentUser | None:
    """The user behind a session cookie or a `Bearer` API token, or None."""
    if not ctx.settings.auth_enabled:
        return None
    header = request.headers.get("authorization", "")
    if header[:7].lower() == "bearer ":
        return await ctx.auth.token_user(header[7:].strip())
    token = request.cookies.get(SESSION_COOKIE)
    return await ctx.auth.session_user(token) if token else None


async def require_user(
    ctx: Ctx, user: Annotated[CurrentUser | None, Depends(current_user)]
) -> CurrentUser | None:
    """API guard: 401 without a valid session or token (None only when auth is off)."""
    if ctx.settings.auth_enabled and user is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Нужен вход: cookie сессии или заголовок Authorization: Bearer <токен>",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


async def page_user(
    ctx: Ctx, user: Annotated[CurrentUser | None, Depends(current_user)]
) -> CurrentUser | None:
    """Page guard: redirect to the login page instead of a bare 401."""
    if ctx.settings.auth_enabled and user is None:
        raise LoginRequiredError
    return user


User = Annotated[CurrentUser | None, Depends(require_user)]
PageUser = Annotated[CurrentUser | None, Depends(page_user)]
