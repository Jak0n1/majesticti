"""Web UI pages (TZ §4.4). Pages are thin shells: check results are loaded and streamed by
static/app.js from the same REST API (TZ F-API-1). Settings and case pages are rendered
server-side from the same functions the API uses."""

from importlib.resources import files
from typing import Annotated

from fastapi import APIRouter, Path, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from majesticti import __version__
from majesticti.api.deps import Ctx
from majesticti.api.routes import list_sources

TEMPLATES = Jinja2Templates(directory=str(files("majesticti.web").joinpath("templates")))
TEMPLATES.env.globals["version"] = __version__

router = APIRouter(include_in_schema=False)


@router.get("/", response_class=HTMLResponse)
async def index(request: Request, ctx: Ctx) -> HTMLResponse:
    return TEMPLATES.TemplateResponse(
        request,
        "index.html",
        {
            "check_id": None,
            "recent": await ctx.history.recent_checks(10),
            "settings": ctx.settings,
        },
    )


@router.get("/check/{check_id}", response_class=HTMLResponse)
async def check_page(
    request: Request, ctx: Ctx, check_id: Annotated[str, Path(max_length=64)]
) -> HTMLResponse:
    # Existence is checked by app.js through the API (memory or history).
    return TEMPLATES.TemplateResponse(
        request,
        "index.html",
        {"check_id": check_id, "recent": [], "settings": ctx.settings},
    )


@router.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request, ctx: Ctx) -> HTMLResponse:
    return TEMPLATES.TemplateResponse(
        request,
        "settings.html",
        {"sources": await list_sources(ctx), "settings": ctx.settings},
    )


@router.get("/case/{tag:path}", response_class=HTMLResponse)
async def case_page(request: Request, ctx: Ctx, tag: str) -> HTMLResponse:
    return TEMPLATES.TemplateResponse(
        request,
        "case.html",
        {"tag": tag, "checks": await ctx.history.case_checks(tag)},
    )
