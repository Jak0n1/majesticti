"""Web UI pages (TZ §4.4). Pages are thin shells: check results are loaded and streamed by
static/app.js from the same REST API (TZ F-API-1). Settings, case, login and profile pages
are rendered server-side.

Forms are plain HTML posts (they work without JavaScript); the CSRF defence is the Origin
check in web/security.py plus SameSite=Lax session cookies.
"""

from importlib.resources import files
from typing import Annotated, Any
from urllib.parse import parse_qs

from fastapi import APIRouter, HTTPException, Path, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from majesticti import __version__
from majesticti.api.deps import (
    SECURE_SESSION_COOKIE,
    SESSION_COOKIE,
    AppContext,
    Ctx,
    PageUser,
    SessionUser,
    session_cookie,
)
from majesticti.api.routes import can_delete, list_sources
from majesticti.auth import AuthError, CurrentUser
from majesticti.core.cache import utcnow
from majesticti.core.extract import defang

TEMPLATES = Jinja2Templates(directory=str(files("majesticti.web").joinpath("templates")))
TEMPLATES.env.globals["version"] = __version__

MAX_FORM_BYTES = 16 * 1024
MAX_ID = 2**63 - 1  # SQLite INTEGER; bigger path ids were a 500 (OverflowError)

router = APIRouter(include_in_schema=False)


def _page(
    request: Request,
    ctx: AppContext,
    user: CurrentUser | None,
    name: str,
    context: dict[str, Any],
    status_code: int = 200,
) -> HTMLResponse:
    return TEMPLATES.TemplateResponse(
        request,
        name,
        {
            "user": user,
            "auth_enabled": ctx.settings.auth_enabled,
            "api_docs": ctx.settings.api_docs,
            **context,
        },
        status_code=status_code,
    )


async def _form(request: Request) -> dict[str, str]:
    """Read a small urlencoded form, stopping as soon as it grows past MAX_FORM_BYTES."""
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_FORM_BYTES:
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Слишком большая форма")
        chunks.append(chunk)
    body = b"".join(chunks)
    parsed = parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
    return {key: values[0] for key, values in parsed.items()}


def _safe_next(target: str | None) -> str:
    """Only local paths: an open redirect would turn the login page into a phishing aid."""
    if target and target.startswith("/") and not target.startswith(("//", "/\\")):
        return target
    return "/"


# --- check pages --------------------------------------------------------------------------


@router.get("/", response_class=HTMLResponse)
async def index(request: Request, ctx: Ctx, user: PageUser) -> HTMLResponse:
    return _page(
        request,
        ctx,
        user,
        "index.html",
        {"check_id": None, "recent": await ctx.history.recent_checks(10), "settings": ctx.settings},
    )


@router.get("/check/{check_id}", response_class=HTMLResponse)
async def check_page(
    request: Request, ctx: Ctx, user: PageUser, check_id: Annotated[str, Path(max_length=64)]
) -> HTMLResponse:
    # Existence (and private-check ownership) is checked by app.js through the API.
    return _page(
        request,
        ctx,
        user,
        "index.html",
        {"check_id": check_id, "recent": [], "settings": ctx.settings},
    )


@router.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request, ctx: Ctx, user: PageUser) -> HTMLResponse:
    return _page(
        request,
        ctx,
        user,
        "settings.html",
        {
            "sources": await list_sources(ctx),
            "settings": ctx.settings,
            "feeds": await ctx.reference.feeds(),
        },
    )


@router.get("/case/{tag:path}", response_class=HTMLResponse)
async def case_page(request: Request, ctx: Ctx, user: PageUser, tag: str) -> HTMLResponse:
    return _page(
        request, ctx, user, "case.html", {"tag": tag, "checks": await ctx.history.case_checks(tag)}
    )


# --- own IOC base: reports -----------------------------------------------------------------


@router.get("/reports", response_class=HTMLResponse)
async def reports_page(request: Request, ctx: Ctx, user: PageUser, q: str = "") -> HTMLResponse:
    return _page(
        request,
        ctx,
        user,
        "reports.html",
        {
            "reports": await ctx.reports.search(q[:500]),
            "q": q[:500],
            "total": await ctx.reports.count(),
        },
    )


@router.get("/reports/{report_id}", response_class=HTMLResponse)
async def report_page(
    request: Request, ctx: Ctx, user: PageUser, report_id: Annotated[int, Path(ge=1, le=MAX_ID)]
) -> HTMLResponse:
    report = await ctx.reports.get(report_id)
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Отчёт не найден")
    by_type: dict[str, list[str]] = {}
    for ioc in report.iocs:
        by_type.setdefault(ioc.type.value, []).append(defang(ioc.value))
    return _page(
        request,
        ctx,
        user,
        "report.html",
        {"report": report, "by_type": by_type, "can_delete": can_delete(report, user)},
    )


@router.post("/reports/{report_id}/delete")
async def delete_report_page(
    ctx: Ctx, user: PageUser, report_id: Annotated[int, Path(ge=1, le=MAX_ID)]
) -> Response:
    report = await ctx.reports.get(report_id)
    if report is not None:
        if not can_delete(report, user):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, "Удалить отчёт может автор или администратор"
            )
        await ctx.reports.delete(report_id)
    return RedirectResponse("/reports", status_code=303)


# --- login / logout -----------------------------------------------------------------------


@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, ctx: Ctx, next: str = "/") -> Response:
    if not ctx.settings.auth_enabled:
        return RedirectResponse("/", status_code=303)
    return _page(
        request,
        ctx,
        None,
        "login.html",
        {"next": _safe_next(next), "error": None, "no_users": await ctx.auth.count_users() == 0},
    )


@router.post("/login", response_class=HTMLResponse)
async def login(request: Request, ctx: Ctx) -> Response:
    if not ctx.settings.auth_enabled:
        return RedirectResponse("/", status_code=303)
    form = await _form(request)
    username = form.get("username", "").strip().lower()
    target = _safe_next(form.get("next"))
    keys = (f"user:{username}", f"ip:{request.client.host if request.client else '-'}")

    def fail(message: str, code: int) -> HTMLResponse:
        return _page(
            request,
            ctx,
            None,
            "login.html",
            {"next": target, "error": message, "no_users": False, "username": username},
            status_code=code,
        )

    if (wait := ctx.limiter.retry_after(*keys)) > 0:
        return fail(
            f"Слишком много попыток входа. Попробуйте через {int(wait // 60) + 1} мин.", 429
        )
    user = await ctx.auth.authenticate(username, form.get("password", ""))
    if user is None:
        ctx.limiter.failed(*keys)
        return fail("Неверное имя пользователя или пароль", 401)
    ctx.limiter.succeeded(keys[0])
    response = RedirectResponse(target, status_code=303)
    https = request.url.scheme == "https"
    response.set_cookie(
        session_cookie(https),
        await ctx.auth.start_session(user.id),
        max_age=ctx.settings.session_hours * 3600,
        httponly=True,
        samesite="lax",
        secure=https,  # required by the __Host- prefix
        path="/",
    )
    return response


@router.post("/logout")
async def logout(request: Request, ctx: Ctx) -> Response:
    if token := request.cookies.get(session_cookie(request.url.scheme == "https")):
        await ctx.auth.end_session(token)
    response = RedirectResponse("/login" if ctx.settings.auth_enabled else "/", status_code=303)
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(SECURE_SESSION_COOKIE, path="/", secure=True)
    return response


# --- profile: own password and API tokens -------------------------------------------------


async def _profile(
    request: Request,
    ctx: Ctx,
    user: CurrentUser,
    *,
    message: str | None = None,
    error: str | None = None,
    new_token: str | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    return _page(
        request,
        ctx,
        user,
        "profile.html",
        {
            "tokens": await ctx.auth.list_tokens(user.id),
            "token_terms": ctx.auth.token_terms(),
            "token_default": ctx.auth.default_token_days(),
            "now": utcnow(),
            "message": message,
            "error": error,
            "new_token": new_token,
        },
        status_code=status_code,
    )


@router.get("/profile", response_class=HTMLResponse)
async def profile(request: Request, ctx: Ctx, user: SessionUser) -> Response:
    if user is None:  # auth is off: there is no account to manage
        return RedirectResponse("/", status_code=303)
    return await _profile(request, ctx, user)


@router.post("/profile/password", response_class=HTMLResponse)
async def change_password(request: Request, ctx: Ctx, user: SessionUser) -> Response:
    if user is None:
        return RedirectResponse("/", status_code=303)
    # Guessing the current password from a hijacked session is limited like logins.
    key = f"password:{user.id}"
    if (wait := ctx.limiter.retry_after(key)) > 0:
        minutes = int(wait // 60) + 1
        return await _profile(
            request,
            ctx,
            user,
            error=f"Слишком много неверных паролей. Попробуйте через {minutes} мин.",
            status_code=429,
        )
    form = await _form(request)
    if form.get("new", "") != form.get("repeat", ""):
        return await _profile(
            request, ctx, user, error="Новые пароли не совпадают", status_code=400
        )
    try:
        await ctx.auth.change_password(user.id, form.get("current", ""), form.get("new", ""))
    except AuthError as exc:
        if "Текущий пароль" in str(exc):
            ctx.limiter.failed(key)
        return await _profile(request, ctx, user, error=str(exc), status_code=400)
    ctx.limiter.succeeded(key)
    keep = request.cookies.get(session_cookie(request.url.scheme == "https"))
    await ctx.auth.end_other_sessions(user.id, keep=keep)
    return await _profile(
        request,
        ctx,
        user,
        message="Пароль изменён. Другие сеансы этой учётки завершены, API-токены отозваны.",
    )


@router.post("/profile/tokens", response_class=HTMLResponse)
async def create_token(request: Request, ctx: Ctx, user: SessionUser) -> Response:
    if user is None:
        return RedirectResponse("/", status_code=303)
    form = await _form(request)
    raw_days = form.get("days", "")
    try:
        days = int(raw_days) if raw_days else None
        token = await ctx.auth.create_token(user.id, form.get("name", ""), days)
    except (ValueError, AuthError):
        return await _profile(
            request, ctx, user, error="Такой срок действия токена недоступен", status_code=400
        )
    return await _profile(request, ctx, user, new_token=token)


@router.post("/profile/tokens/{token_id}/revoke")
async def revoke_token(
    ctx: Ctx, user: SessionUser, token_id: Annotated[int, Path(ge=1, le=MAX_ID)]
) -> Response:
    if user is not None:
        await ctx.auth.revoke_token(user.id, token_id)
    return RedirectResponse("/profile", status_code=303)
