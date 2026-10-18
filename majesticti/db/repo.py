"""Repositories: persistent cache, daily quotas and check history."""

import asyncio
from collections.abc import Callable, Iterable, Sequence
from datetime import date, datetime, timedelta

from pydantic import BaseModel
from sqlalchemy import Select, delete, exists, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from majesticti.core.cache import utcnow
from majesticti.core.models import AggregateResult, AggregateVerdict, Ioc, IocType, SourceResult
from majesticti.core.quota import utc_today
from majesticti.db.models import (
    CacheEntry,
    Check,
    CheckIoc,
    IocRow,
    QuotaUsage,
    SourceResultRow,
    User,
)

Sessions = async_sessionmaker[AsyncSession]


def _dump(result: SourceResult) -> dict[str, object]:
    return result.model_dump(mode="json", exclude={"raw"})


class SqlCache:
    """ResultCache backed by the database (TZ F-EN-4)."""

    def __init__(self, sessions: Sessions, clock: Callable[[], datetime] = utcnow) -> None:
        self._sessions = sessions
        self._clock = clock

    async def get(self, source: str, ioc: Ioc) -> SourceResult | None:
        async with self._sessions() as session:
            entry = await session.get(CacheEntry, (source, ioc.type.value, ioc.value))
        if entry is None or entry.expires_at <= self._clock():
            return None
        result = SourceResult.model_validate(entry.payload)
        return result.model_copy(update={"from_cache": True, "latency_ms": 0})

    async def set(self, result: SourceResult, ttl: timedelta) -> None:
        async with self._sessions.begin() as session:
            await session.merge(
                CacheEntry(
                    source=result.source,
                    ioc_type=result.ioc.type.value,
                    ioc_value=result.ioc.value,
                    payload=_dump(result),
                    expires_at=self._clock() + ttl,
                )
            )

    async def purge_expired(self) -> int:
        async with self._sessions.begin() as session:
            res = await session.execute(
                delete(CacheEntry).where(CacheEntry.expires_at <= self._clock())
            )
        return res.rowcount  # type: ignore[attr-defined, no-any-return]


class SqlQuota:
    """QuotaTracker backed by the database. Single-process app: an asyncio lock is enough."""

    def __init__(self, sessions: Sessions, today: Callable[[], date] = utc_today) -> None:
        self._sessions = sessions
        self._today = today
        self._lock = asyncio.Lock()

    async def try_acquire(self, source: str, limit: int) -> bool:
        async with self._lock, self._sessions.begin() as session:
            row = await session.get(QuotaUsage, (source, self._today()))
            if row is None:
                if limit <= 0:
                    return False
                session.add(QuotaUsage(source=source, day=self._today(), used=1))
                return True
            if row.used >= limit:
                return False
            row.used += 1
            return True

    async def used(self, source: str) -> int:
        async with self._sessions() as session:
            row = await session.get(QuotaUsage, (source, self._today()))
        return row.used if row is not None else 0


# --- History -----------------------------------------------------------------------


class CheckIocRecord(BaseModel):
    ioc: Ioc
    aggregate: AggregateVerdict | None
    conflict: bool


class CheckRecord(BaseModel):
    id: str
    created_at: datetime
    case_tag: str | None
    username: str | None = None
    iocs: list[CheckIocRecord]
    results: list[SourceResult]


class CheckSummary(BaseModel):
    id: str
    created_at: datetime
    case_tag: str | None
    ioc_count: int
    malicious: int = 0  # IOCs with the aggregate verdict "malicious"
    username: str | None = None


class Sighting(BaseModel):
    """A previous check in which an IOC appeared (TZ F-UI-8)."""

    check_id: str
    created_at: datetime
    case_tag: str | None
    aggregate: AggregateVerdict | None
    username: str | None = None


class HistoryRepo:
    def __init__(self, sessions: Sessions, clock: Callable[[], datetime] = utcnow) -> None:
        self._sessions = sessions
        self._clock = clock

    @staticmethod
    async def _ioc_id(session: AsyncSession, ioc: Ioc) -> int:
        ioc_id = await session.scalar(
            select(IocRow.id).where(IocRow.type == ioc.type.value, IocRow.value == ioc.value)
        )
        if ioc_id is None:
            raise LookupError(f"IOC is not part of any stored check: {ioc.type.value}")
        return ioc_id

    async def create_check(
        self,
        check_id: str,
        *,
        created_at: datetime,
        case_tag: str | None,
        input_hash: str,
        iocs: Sequence[Ioc],
        user_id: int | None = None,
    ) -> None:
        async with self._sessions.begin() as session:
            session.add(
                Check(
                    id=check_id,
                    created_at=created_at,
                    case_tag=case_tag,
                    input_hash=input_hash,
                    ioc_count=len(iocs),
                    user_id=user_id,
                )
            )
            for position, ioc in enumerate(iocs):
                row = await session.scalar(
                    select(IocRow).where(IocRow.type == ioc.type.value, IocRow.value == ioc.value)
                )
                if row is None:
                    row = IocRow(
                        type=ioc.type.value,
                        value=ioc.value,
                        first_seen_at=created_at,
                        last_seen_at=created_at,
                    )
                    session.add(row)
                else:
                    row.last_seen_at = max(row.last_seen_at, created_at)
                # Explicit link row: appending to `check.iocs` would trigger a lazy load
                # (sync IO) after autoflush, which async sessions do not allow.
                session.add(CheckIoc(check_id=check_id, ioc=row, position=position, conflict=False))

    async def add_result(self, check_id: str, result: SourceResult) -> None:
        async with self._sessions.begin() as session:
            session.add(
                SourceResultRow(
                    check_id=check_id,
                    ioc_id=await self._ioc_id(session, result.ioc),
                    source=result.source,
                    verdict=result.verdict.value,
                    payload=_dump(result),
                )
            )

    async def set_aggregates(self, check_id: str, aggregates: Iterable[AggregateResult]) -> None:
        async with self._sessions.begin() as session:
            for agg in aggregates:
                link = await session.get(CheckIoc, (check_id, await self._ioc_id(session, agg.ioc)))
                if link is not None:
                    link.aggregate_verdict = agg.verdict.value
                    link.conflict = agg.conflict

    async def get_check(self, check_id: str) -> CheckRecord | None:
        async with self._sessions() as session:
            check = await session.get(Check, check_id)
            if check is None:
                return None
            await session.refresh(check, ["iocs", "results"])
            return CheckRecord(
                id=check.id,
                created_at=check.created_at,
                case_tag=check.case_tag,
                username=check.user.username if check.user else None,
                iocs=[
                    CheckIocRecord(
                        ioc=Ioc(value=link.ioc.value, type=IocType(link.ioc.type)),
                        aggregate=(
                            AggregateVerdict(link.aggregate_verdict)
                            if link.aggregate_verdict
                            else None
                        ),
                        conflict=link.conflict,
                    )
                    for link in check.iocs
                ],
                results=[SourceResult.model_validate(r.payload) for r in check.results],
            )

    async def sightings(
        self, ioc: Ioc, *, exclude_check: str | None = None, limit: int = 20
    ) -> list[Sighting]:
        query = (
            select(
                Check.id,
                Check.created_at,
                Check.case_tag,
                CheckIoc.aggregate_verdict,
                User.username,
            )
            .join(CheckIoc, CheckIoc.check_id == Check.id)
            .join(IocRow, IocRow.id == CheckIoc.ioc_id)
            .outerjoin(User, User.id == Check.user_id)
            .where(IocRow.type == ioc.type.value, IocRow.value == ioc.value)
            .order_by(Check.created_at.desc())
            .limit(limit)
        )
        if exclude_check is not None:
            query = query.where(Check.id != exclude_check)
        async with self._sessions() as session:
            rows = (await session.execute(query)).all()
        return [
            Sighting(
                check_id=r[0],
                created_at=r[1],
                case_tag=r[2],
                aggregate=AggregateVerdict(r[3]) if r[3] else None,
                username=r[4],
            )
            for r in rows
        ]

    async def _summaries(self, query: Select[Check]) -> list[CheckSummary]:
        malicious = (
            select(func.count())
            .where(
                CheckIoc.check_id == Check.id,
                CheckIoc.aggregate_verdict == AggregateVerdict.MALICIOUS.value,
            )
            .correlate(Check)
            .scalar_subquery()
        )
        async with self._sessions() as session:
            rows = (await session.execute(query.add_columns(malicious))).all()
        return [
            CheckSummary(
                id=c.id,
                created_at=c.created_at,
                case_tag=c.case_tag,
                ioc_count=c.ioc_count,
                malicious=count,
                username=c.user.username if c.user else None,
            )
            for c, count in rows
        ]

    async def case_checks(self, case_tag: str) -> list[CheckSummary]:
        return await self._summaries(
            select(Check).where(Check.case_tag == case_tag).order_by(Check.created_at)
        )

    async def recent_checks(self, limit: int = 20) -> list[CheckSummary]:
        return await self._summaries(select(Check).order_by(Check.created_at.desc()).limit(limit))

    async def purge_older_than(self, cutoff: datetime) -> int:
        """Retention (TZ F-HS-3): drop old checks and IOCs no longer referenced by any check."""
        async with self._sessions.begin() as session:
            res = await session.execute(delete(Check).where(Check.created_at < cutoff))
            await session.execute(
                delete(IocRow).where(~exists().where(CheckIoc.ioc_id == IocRow.id))
            )
        return res.rowcount  # type: ignore[attr-defined, no-any-return]

    async def count_checks(self) -> int:
        async with self._sessions() as session:
            return await session.scalar(select(func.count()).select_from(Check)) or 0
