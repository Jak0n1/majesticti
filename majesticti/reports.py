"""The team's own IOC base: indicators from threat-hunting reports (TZ F-VD-8 blocklist).

Many indicators from closed reports (vendor portals, internal hunts, past incidents) are in
no public source. A report is pasted or uploaded as text; its indicators are extracted and
stored. During checks the "reports" source looks them up like any other source: a match
from a report marked malicious gives a high-trust `malicious`, so the IOC is flagged even
when public sources know nothing.
"""

from collections.abc import Callable, Sequence
from datetime import date, datetime
from enum import StrEnum
from typing import ClassVar

import httpx
from pydantic import BaseModel
from sqlalchemy import Select, delete, func, select

from majesticti.connectors.base import Connector
from majesticti.core.cache import utcnow
from majesticti.core.extract import extract
from majesticti.core.models import Ioc, IocType, SkippedIoc, SourceResult, SourceVerdict, Trust
from majesticti.db.models import Report, ReportIoc
from majesticti.db.repo import Sessions

MAX_IOCS_PER_REPORT = 5000
MAX_SHOWN_MATCHES = 3


class ReportError(Exception):
    """A user-facing problem: the message is shown as is."""


class ReportVerdict(StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"


class ReportSummary(BaseModel):
    id: int
    title: str
    source: str | None
    url: str | None
    published: date | None
    verdict: ReportVerdict
    notes: str | None
    ioc_count: int
    created_at: datetime
    username: str | None
    user_id: int | None


class ReportDetail(ReportSummary):
    iocs: list[Ioc]


class CreatedReport(BaseModel):
    report: ReportSummary
    skipped: list[SkippedIoc]


def _summary(r: Report) -> ReportSummary:
    return ReportSummary(
        id=r.id,
        title=r.title,
        source=r.source,
        url=r.url,
        published=r.published,
        verdict=ReportVerdict(r.verdict),
        notes=r.notes,
        ioc_count=r.ioc_count,
        created_at=r.created_at,
        username=r.user.username if r.user else None,
        user_id=r.user_id,
    )


def _clean(value: str | None, limit: int) -> str | None:
    value = (value or "").strip()
    return value[:limit] or None


class ReportRepo:
    def __init__(self, sessions: Sessions, clock: Callable[[], datetime] = utcnow) -> None:
        self._sessions = sessions
        self._clock = clock

    async def create(
        self,
        *,
        title: str,
        text: str,
        verdict: ReportVerdict = ReportVerdict.MALICIOUS,
        source: str | None = None,
        url: str | None = None,
        published: date | None = None,
        notes: str | None = None,
        user_id: int | None = None,
    ) -> CreatedReport:
        """Extract indicators from `text` and store them. Raises InputTooLargeError."""
        title = (title or "").strip()[:300]
        if not title:
            raise ReportError("Укажите название отчёта")
        if url and not url.strip().lower().startswith(("https://", "http://")):
            raise ReportError("Ссылка должна начинаться с http:// или https://")
        found = extract(text, max_iocs=MAX_IOCS_PER_REPORT)
        if not found.iocs:
            raise ReportError("В тексте не найдено ни одного индикатора")
        async with self._sessions.begin() as session:
            report = Report(
                title=title,
                source=_clean(source, 200),
                url=_clean(url, 2000),
                published=published,
                verdict=verdict.value,
                notes=_clean(notes, 5000),
                ioc_count=len(found.iocs),
                created_at=self._clock(),
                user_id=user_id,
            )
            session.add(report)
            await session.flush()
            session.add_all(
                ReportIoc(report_id=report.id, type=ioc.type.value, value=ioc.value)
                for ioc in found.iocs
            )
            report_id = report.id
        detail = await self.get(report_id)
        assert detail is not None  # noqa: S101 — just written in the same call
        return CreatedReport(
            report=ReportSummary.model_validate(detail.model_dump(exclude={"iocs"})),
            skipped=found.skipped,
        )

    async def _list(self, query: Select[Report]) -> list[ReportSummary]:
        async with self._sessions() as session:
            return [_summary(r) for r in await session.scalars(query)]

    async def search(self, q: str | None = None, limit: int = 200) -> list[ReportSummary]:
        """Newest first. `q` matches the title or source, or an indicator inside a report.

        Text matching is done here, not in SQL: SQLite's LIKE/lower() fold ASCII only, so
        «шпион» would not find «Шпион». A team has hundreds of reports, not millions.
        """
        query = select(Report).order_by(Report.created_at.desc())
        q = (q or "").strip()
        if not q:
            return await self._list(query.limit(limit))
        with_ioc: set[int] = set()
        found = extract(q, max_iocs=1)
        if found.iocs:
            ioc = found.iocs[0]
            async with self._sessions() as session:
                with_ioc = set(
                    await session.scalars(
                        select(ReportIoc.report_id).where(
                            ReportIoc.type == ioc.type.value, ReportIoc.value == ioc.value
                        )
                    )
                )
        needle = q.casefold()
        return [
            r
            for r in await self._list(query)
            if r.id in with_ioc
            or needle in r.title.casefold()
            or needle in (r.source or "").casefold()
        ][:limit]

    async def get(self, report_id: int) -> ReportDetail | None:
        async with self._sessions() as session:
            report = await session.get(Report, report_id)
            if report is None:
                return None
            rows = await session.scalars(
                select(ReportIoc).where(ReportIoc.report_id == report_id).order_by(ReportIoc.id)
            )
            iocs = [Ioc(value=r.value, type=IocType(r.type)) for r in rows]
            return ReportDetail(**_summary(report).model_dump(), iocs=iocs)

    async def delete(self, report_id: int) -> None:
        async with self._sessions.begin() as session:
            await session.execute(delete(ReportIoc).where(ReportIoc.report_id == report_id))
            await session.execute(delete(Report).where(Report.id == report_id))

    async def matches(self, ioc: Ioc) -> list[ReportSummary]:
        """Reports containing this exact indicator, malicious ones first, newest first."""
        query = (
            select(Report)
            .join(ReportIoc, ReportIoc.report_id == Report.id)
            .where(ReportIoc.type == ioc.type.value, ReportIoc.value == ioc.value)
            .order_by(Report.verdict, Report.created_at.desc())  # "malicious" < "suspicious"
        )
        return await self._list(query)

    async def count(self) -> int:
        async with self._sessions() as session:
            return await session.scalar(select(func.count()).select_from(Report)) or 0


def _label(report: ReportSummary) -> str:
    parts = [f"«{report.title}»"]
    if report.source:
        parts.append(report.source)
    if report.published:
        parts.append(report.published.strftime("%d.%m.%Y"))
    if report.username:  # who to ask about it
        parts.append(f"добавил {report.username}")
    return ", ".join(parts)


class ReportsConnector(Connector):
    """Source "Свои отчёты": looks indicators up in the team's report base."""

    name = "reports"
    title = "Свои отчёты"
    supported_types = frozenset(IocType)
    trust = Trust.HIGH  # analyst-curated: what the team itself confirmed
    cacheable: ClassVar[bool] = False  # local and instant; reports are added and deleted
    max_concurrency = 8

    def __init__(self, repo: ReportRepo) -> None:
        super().__init__()
        self._repo = repo

    async def query(self, ioc: Ioc, client: httpx.AsyncClient) -> SourceResult:
        found = await self._repo.matches(ioc)
        if not found:
            return self.result(ioc, SourceVerdict.NOT_FOUND, summary="Нет в ваших отчётах")
        malicious = any(r.verdict is ReportVerdict.MALICIOUS for r in found)
        shown: Sequence[ReportSummary] = found[:MAX_SHOWN_MATCHES]
        summary = "Найден в отчёте " + "; ".join(_label(r) for r in shown)
        if len(found) > len(shown):
            summary += f" и ещё в {len(found) - len(shown)}"
        return self.result(
            ioc,
            SourceVerdict.MALICIOUS if malicious else SourceVerdict.SUSPICIOUS,
            summary=summary,
            details={
                "reports": [
                    {
                        "id": r.id,
                        "title": r.title,
                        "source": r.source,
                        "verdict": r.verdict.value,
                        "author": r.username,
                    }
                    for r in found
                ],
            },
            tags=sorted({r.source for r in found if r.source}),
            evidence_url=f"/reports/{found[0].id}",
        )
