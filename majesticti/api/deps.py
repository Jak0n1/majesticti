"""Application state shared by the routes (built once in the app lifespan) and the
authentication dependencies."""

from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from starlette.datastructures import Headers
from starlette.requests import cookie_parser
from starlette.types import Scope

from majesticti.api.runs import RunRegistry
from majesticti.auth import AuthRepo, CurrentUser, LoginLimiter
from majesticti.config import Settings
from majesticti.connectors.base import Connector
from majesticti.db.repo import HistoryRepo, ReferenceRepo, Sessions, SqlCache, SqlQuota
from majesticti.reports import ReportRepo
from majesticti.service import CheckService

# Over https the cookie has the __Host- prefix: browsers then force Secure, Path=/ and no
# Domain, so a page on a sibling subdomain (*.corp.local) cannot plant its own session.
# Plain http (a single analyst on localhost) keeps the unprefixed name.
SESSION_COOKIE = "mti_session"
SECURE_SESSION_COOKIE = "__Host-mti_session"


def session_cookie(https: bool) -> str:
    return SECURE_SESSION_COOKIE if https else SESSION_COOKIE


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
    reference: ReferenceRepo


def get_ctx(request: Request) -> AppContext:
    ctx: AppContext = request.app.state.ctx
    return ctx


Ctx = Annotated[AppContext, Depends(get_ctx)]


class LoginRequiredError(Exception):
    """A page needs a logged-in user; the app answers with a redirect to /login."""


async def user_from_headers(
    ctx: AppContext, authorization: str, cookie: str, *, https: bool
) -> CurrentUser | None:
    """The user behind a `Bearer` API token or a session cookie, or None. Shared by the
    route dependencies and the security middleware (which checks before reading a body)."""
    if authorization[:7].lower() == "bearer ":
        return await ctx.auth.token_user(authorization[7:].strip())
    token = cookie_parser(cookie).get(session_cookie(https))
    return await ctx.auth.session_user(token) if token else None


async def current_user(request: Request, ctx: Ctx) -> CurrentUser | None:
    """The user behind a session cookie or a `Bearer` API token, or None."""
    if not ctx.settings.auth_enabled:
        return None
    return await user_from_headers(
        ctx,
        request.headers.get("authorization", ""),
        request.headers.get("cookie", ""),
        https=request.url.scheme == "https",
    )


async def may_send_body(scope: Scope) -> bool:
    """SecurityMiddleware gate: a valid session or token (anyone when auth is off)."""
    ctx: AppContext = scope["app"].state.ctx
    if not ctx.settings.auth_enabled:
        return True
    headers = Headers(scope=scope)
    user = await user_from_headers(
        ctx,
        headers.get("authorization", ""),
        headers.get("cookie", ""),
        https=scope.get("scheme") == "https",
    )
    return user is not None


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


async def session_user(
    request: Request, ctx: Ctx, user: Annotated[CurrentUser | None, Depends(page_user)]
) -> CurrentUser | None:
    """Profile pages (password, API tokens): browser session only. A leaked API token must
    not be able to mint more tokens or guess the password."""
    if request.headers.get("authorization"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Профиль доступен только из браузера")
    return user


User = Annotated[CurrentUser | None, Depends(require_user)]
PageUser = Annotated[CurrentUser | None, Depends(page_user)]
SessionUser = Annotated[CurrentUser | None, Depends(session_user)]
