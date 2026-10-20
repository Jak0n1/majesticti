"""REST API v1 (TZ §6.5, F-API-1). The web UI uses the same endpoints."""

from collections.abc import AsyncIterator, Sequence
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Path, Query, Response, status
from fastapi.sse import EventSourceResponse, ServerSentEvent
from sqlalchemy import text

from majesticti import __version__
from majesticti.api.deps import AppContext, Ctx, User, require_user
from majesticti.api.export import to_csv, to_json, to_markdown, to_navigator
from majesticti.api.runs import CheckRun
from majesticti.api.schemas import (
    CheckCreated,
    CheckRequest,
    CheckState,
    CheckStatus,
    ExtractRequest,
    ExtractResponse,
    Health,
    IocHistory,
    IocState,
    ReportCreate,
    SourceInfo,
    StreamDone,
)
from majesticti.attack import family_names
from majesticti.auth import CurrentUser
from majesticti.connectors import discover
from majesticti.core.extract import defang, extract
from majesticti.core.models import Ioc, SkippedIoc, SourceResult
from majesticti.db.repo import CheckRecord, CheckSummary, FeedState
from majesticti.reports import (
    CreatedReport,
    ReportDetail,
    ReportError,
    ReportSummary,
)
from majesticti.service import CheckEvent

# Every endpoint needs a logged-in user (session cookie or Bearer token) unless auth is off;
# only the health check is public (Docker healthcheck, monitoring).
router = APIRouter(prefix="/api/v1", dependencies=[Depends(require_user)])
MAX_ID = 2**63 - 1  # SQLite INTEGER
public_router = APIRouter(prefix="/api/v1")


# --- helpers --------------------------------------------------------------------------


def _state(
    ctx: AppContext,
    *,
    iocs: Sequence[Ioc],
    results: Sequence[SourceResult],
    skipped: list[SkippedIoc],
    **meta: object,
) -> CheckState:
    by_ioc: dict[Ioc, list[SourceResult]] = {ioc: [] for ioc in iocs}
    for result in results:
        by_ioc.setdefault(result.ioc, []).append(result)
    return CheckState.model_validate(
        {
            **meta,
            "received": len(results),
            "skipped": skipped,
            "iocs": [
                IocState(
                    ioc=ioc,
                    defanged=defang(ioc.value),
                    aggregate=ctx.service.aggregate(ioc, rs),
                    results=sorted(rs, key=lambda r: r.source),
                )
                for ioc, rs in by_ioc.items()
            ],
        }
    )


def _run_state(ctx: AppContext, run: CheckRun) -> CheckState:
    p = run.prepared
    if run.failed:
        state = CheckStatus.FAILED
    else:
        state = CheckStatus.DONE if run.done else CheckStatus.RUNNING
    return _state(
        ctx,
        iocs=p.extraction.iocs,
        results=[e.result for e in run.events],
        skipped=p.extraction.skipped,
        id=p.id,
        created_at=p.created_at,
        case_tag=p.case_tag,
        private=p.private,
        status=state,
        expected=run.expected,
        username=p.username,
        from_url=p.extraction.from_url,
    )


def _record_state(ctx: AppContext, record: CheckRecord) -> CheckState:
    # Aggregates are recomputed from stored answers: same rules, current allowlist.
    return _state(
        ctx,
        iocs=[item.ioc for item in record.iocs],
        results=record.results,
        skipped=[],
        id=record.id,
        created_at=record.created_at,
        case_tag=record.case_tag,
        private=False,
        status=CheckStatus.DONE,
        expected=len(record.results),
        username=record.username,
    )


async def find_check(check_id: str, ctx: Ctx, user: User) -> CheckRun | CheckRecord:
    """A running/recent check from memory, else a stored one from history.
    A private check is visible to its author only; stored checks are shared by the team."""
    run = ctx.registry.get(check_id)
    if run is not None:
        if run.prepared.private and user is not None and run.prepared.user_id != user.id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Проверка не найдена")
        return run
    record = await ctx.history.get_check(check_id)
    if record is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Проверка не найдена")
    return record


FoundCheck = Annotated[CheckRun | CheckRecord, Depends(find_check)]


def _check_id(check: CheckRun | CheckRecord) -> str:
    return check.prepared.id if isinstance(check, CheckRun) else check.id


def _check_state(ctx: AppContext, check: CheckRun | CheckRecord) -> CheckState:
    return _run_state(ctx, check) if isinstance(check, CheckRun) else _record_state(ctx, check)


async def _with_reference(ctx: AppContext, state: CheckState) -> CheckState:
    """Reference data is looked up on every read, so an old check shows today's KEV, EPSS and
    ATT&CK."""
    results = [r for item in state.iocs for r in item.results]
    cves = {c for r in results for c in r.cves}
    if cves:
        state.cve_info = await ctx.reference.lookup(cves)
    families = family_names(results)
    techniques = {t.id for r in results for t in r.techniques}
    if families or techniques:
        state.attack = await ctx.reference.attack(families, techniques)
    return state


# --- endpoints ------------------------------------------------------------------------


@router.post("/extract")
async def extract_iocs(body: ExtractRequest, ctx: Ctx) -> ExtractResponse:
    """Extract IOCs from text without checking them."""
    result = extract(body.input, max_iocs=ctx.settings.max_iocs_per_check)
    return ExtractResponse(iocs=result.iocs, skipped=result.skipped)


@router.post("/check", status_code=status.HTTP_201_CREATED)
async def start_check(body: CheckRequest, ctx: Ctx, user: User) -> CheckCreated:
    """Start a check. Results arrive via /stream (SSE) or by polling /check/{id}."""
    if body.sources is not None:
        active = {c.name for c in ctx.connectors if c.configured}
        unknown = sorted(set(body.sources) - active)
        if unknown:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                f"Источники не настроены или не существуют: {', '.join(unknown)}",
            )
    prepared = await ctx.service.prepare(
        body.input,
        case_tag=body.case_tag,
        private=body.private,
        user_id=user.id if user else None,
        username=user.username if user else None,
        url_hosts=ctx.settings.check_url_hosts if body.url_hosts is None else body.url_hosts,
    )
    stream = ctx.service.run(prepared, sources=body.sources, use_cache=not body.no_cache)
    run = ctx.registry.start(prepared, stream, ctx.service.plan_size(prepared, body.sources))
    base = f"{router.prefix}/check/{prepared.id}"
    return CheckCreated(
        check_id=prepared.id,
        status_url=base,
        stream_url=f"{base}/stream",
        expected=run.expected,
        iocs=prepared.extraction.iocs,
        skipped=prepared.extraction.skipped,
    )


@router.get("/check/{check_id}")
async def get_check(check: FoundCheck, ctx: Ctx) -> CheckState:
    """Current state: every answer received so far, grouped by IOC, with aggregates."""
    return await _with_reference(ctx, _check_state(ctx, check))


@router.get("/check/{check_id}/stream", response_class=EventSourceResponse)
async def stream_check(
    check: FoundCheck,
    ctx: Ctx,
    last_event_id: Annotated[str | None, Header()] = None,
) -> AsyncIterator[ServerSentEvent]:
    """SSE: a `result` event per source answer (CheckEvent), then one `done` event.
    Event ids are positions, so a reconnecting EventSource resumes where it stopped."""
    # ASCII digits only ("²".isdigit() is True too), and short enough for int().
    event_id = last_event_id or ""
    valid = event_id.isascii() and event_id.isdigit() and len(event_id) <= 9
    skip = int(event_id) + 1 if valid else 0
    if isinstance(check, CheckRun):
        index = 0
        async for event in check.follow():
            if index >= skip:
                yield ServerSentEvent(data=event, event="result", id=str(index))
            index += 1
        final = _run_state(ctx, check).status
    else:
        seen: dict[Ioc, list[SourceResult]] = {}
        for index, result in enumerate(check.results):
            seen.setdefault(result.ioc, []).append(result)
            if index >= skip:
                event = CheckEvent(
                    check_id=check.id,
                    result=result,
                    aggregate=ctx.service.aggregate(result.ioc, seen[result.ioc]),
                )
                yield ServerSentEvent(data=event, event="result", id=str(index))
        final = CheckStatus.DONE
    yield ServerSentEvent(data=StreamDone(check_id=_check_id(check), status=final), event="done")


@router.get("/check/{check_id}/export")
async def export_check(
    check: FoundCheck,
    ctx: Ctx,
    fmt: Annotated[Literal["csv", "json", "md"], Query(alias="format")] = "csv",
) -> Response:
    state = await _with_reference(ctx, _check_state(ctx, check))
    filename = f"majesticti-{state.id[:8]}.{fmt}"
    if fmt == "csv":
        content, media = to_csv(state), "text/csv; charset=utf-8"
    elif fmt == "md":
        titles = {c.name: c.title for c in ctx.connectors}
        content, media = to_markdown(state, titles), "text/markdown; charset=utf-8"
    else:
        content, media = to_json(state), "application/json"
    return Response(
        content,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/check/{check_id}/navigator")
async def navigator_layer(
    check: FoundCheck,
    ctx: Ctx,
    ioc: Annotated[str | None, Query(description="one IOC of the check; all when omitted")] = None,
) -> Response:
    """A layer for MITRE ATT&CK Navigator: the techniques sources tie to the IOC and those of
    the families they name. Built on request and never stored, so private checks stay private."""
    state = await _with_reference(ctx, _check_state(ctx, check))
    items = [item for item in state.iocs if ioc is None or item.ioc.value == ioc]
    if not items:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Индикатор не найден в проверке")
    layer = to_navigator(state, items)
    if layer is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Нет техник MITRE ATT&CK")
    return Response(
        layer,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="majesticti-{state.id[:8]}-attack.json"'
        },
    )


@router.get("/reference")
async def reference_feeds(ctx: Ctx) -> list[FeedState]:
    """Reference data the portal has: CISA KEV, FIRST EPSS and MITRE ATT&CK versions, where
    from, when."""
    return list((await ctx.reference.feeds()).values())


@router.get("/ioc/{value:path}")
async def ioc_history(value: str, ctx: Ctx) -> IocHistory:
    """Previous checks with this IOC and unexpired cached answers. Queries no source."""
    found = extract(value, max_iocs=1)
    if not found.iocs:
        reason = f" ({found.skipped[0].reason.value})" if found.skipped else ""
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"Не распознан индикатор{reason}"
        )
    ioc = found.iocs[0]
    cached = [
        r
        for c in ctx.connectors
        if c.configured and c.supports(ioc)
        if (r := await ctx.cache.get(c.name, ioc)) is not None
    ]
    return IocHistory(
        ioc=ioc,
        defanged=defang(ioc.value),
        sightings=await ctx.history.sightings(ioc),
        cached=cached,
        reports=await ctx.reports.matches(ioc),
    )


@router.post("/reports", status_code=status.HTTP_201_CREATED)
async def create_report(body: ReportCreate, ctx: Ctx, user: User) -> CreatedReport:
    """Add a report to your own IOC base; its indicators are extracted from `text`."""
    try:
        return await ctx.reports.create(
            title=body.title,
            text=body.text,
            verdict=body.verdict,
            source=body.source,
            url=body.url,
            published=body.published,
            notes=body.notes,
            user_id=user.id if user else None,
        )
    except ReportError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc


@router.get("/reports")
async def list_reports(
    ctx: Ctx, q: Annotated[str | None, Query(max_length=500)] = None
) -> list[ReportSummary]:
    """Newest first; `q` searches titles, sources and indicators."""
    return await ctx.reports.search(q)


@router.get("/reports/{report_id}")
async def get_report(report_id: Annotated[int, Path(ge=1, le=MAX_ID)], ctx: Ctx) -> ReportDetail:
    report = await ctx.reports.get(report_id)
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Отчёт не найден")
    return report


def can_delete(report: ReportSummary, user: CurrentUser | None) -> bool:
    """The author or an admin (anyone when auth is off)."""
    return user is None or user.is_admin or report.user_id == user.id


@router.delete("/reports/{report_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_report(
    report_id: Annotated[int, Path(ge=1, le=MAX_ID)], ctx: Ctx, user: User
) -> Response:
    report = await ctx.reports.get(report_id)
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Отчёт не найден")
    if not can_delete(report, user):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Удалить отчёт может автор или администратор"
        )
    await ctx.reports.delete(report_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/checks")
async def recent_checks(
    ctx: Ctx, limit: Annotated[int, Query(ge=1, le=200)] = 20
) -> list[CheckSummary]:
    """Latest stored checks, newest first (private checks are never listed)."""
    return await ctx.history.recent_checks(limit)


@router.get("/cases/{tag:path}")
async def case_checks(tag: str, ctx: Ctx) -> list[CheckSummary]:
    """Stored checks with this case tag, oldest first."""
    return await ctx.history.case_checks(tag)


@router.get("/sources")
async def list_sources(ctx: Ctx) -> list[SourceInfo]:
    """Every source: key status, trust, today's quota usage. Never exposes keys."""
    infos = [
        SourceInfo(
            name=c.name,
            title=c.title,
            supported_types=sorted(c.supported_types),
            trust=c.trust,
            passive=c.passive,
            key_required=c.key_setting is not None,
            configured=c.configured,
            disabled=False,
            daily_limit=c.daily_limit,
            used_today=await ctx.quota.used(c.name),
        )
        for c in ctx.connectors
    ]
    for cls in discover():
        if cls.name in ctx.settings.disabled_sources:
            key = getattr(ctx.settings, cls.key_setting) if cls.key_setting else None
            infos.append(
                SourceInfo(
                    name=cls.name,
                    title=cls.title,
                    supported_types=sorted(cls.supported_types),
                    trust=cls.trust,
                    passive=cls.passive,
                    key_required=cls.key_setting is not None,
                    configured=cls.key_setting is None or key is not None,
                    disabled=True,
                    daily_limit=None,
                    used_today=await ctx.quota.used(cls.name),
                )
            )
    return sorted(infos, key=lambda i: i.name)


@public_router.get("/health")
async def health(ctx: Ctx, response: Response) -> Health:
    try:
        async with ctx.sessions() as session:
            await session.execute(text("SELECT 1"))
        database = "ok"
    except Exception:  # health must answer, whatever broke
        database = "error"
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return Health(
        status="ok" if database == "ok" else "degraded", version=__version__, database=database
    )
