"""Repositories: persistent cache, daily quotas, check history and reference data."""

import asyncio
from collections.abc import Callable, Iterable, Sequence
from datetime import date, datetime, timedelta

from pydantic import BaseModel
from sqlalchemy import Select, delete, exists, func, insert, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from majesticti.attack import family_key
from majesticti.core.cache import utcnow
from majesticti.core.models import (
    AggregateResult,
    AggregateVerdict,
    AttackFamily,
    AttackInfo,
    AttackTactic,
    AttackTechniqueInfo,
    CveInfo,
    Ioc,
    IocType,
    SourceResult,
)
from majesticti.core.quota import utc_today
from majesticti.db.models import (
    AttackEntry,
    CacheEntry,
    Check,
    CheckIoc,
    EpssScore,
    IocRow,
    KevEntry,
    QuotaUsage,
    ReferenceFeed,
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
        # One statement, not read-then-insert: two checks of the same IOC finishing together
        # must both succeed (the later answer wins), not fail on the primary key.
        row = {"payload": _dump(result), "expires_at": self._clock() + ttl}
        upsert = sqlite_insert(CacheEntry).values(
            source=result.source, ioc_type=result.ioc.type.value, ioc_value=result.ioc.value, **row
        )
        async with self._sessions.begin() as session:
            await session.execute(
                upsert.on_conflict_do_update(
                    index_elements=["source", "ioc_type", "ioc_value"], set_=row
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


# --- Reference data: CISA KEV, FIRST EPSS, MITRE ATT&CK --------------------------------


class FeedState(BaseModel):
    name: str  # kev | epss | attack
    version: str  # the feed's own date (ISO); ATT&CK: "2026-10-13 v20.0"
    rows: int
    origin: str
    loaded_at: datetime
    checked_at: datetime


_FEED_TABLES: dict[str, type[KevEntry] | type[EpssScore] | type[AttackEntry]] = {
    "kev": KevEntry,
    "epss": EpssScore,
    "attack": AttackEntry,
}
_INSERT_CHUNK = 10_000
_LOOKUP_CHUNK = 500


class ReferenceRepo:
    """Reference feeds in the database: replaced as a whole, looked up by CVE id (KEV, EPSS)
    or by family name and technique id (ATT&CK)."""

    def __init__(self, sessions: Sessions, clock: Callable[[], datetime] = utcnow) -> None:
        self._sessions = sessions
        self._clock = clock

    async def feeds(self) -> dict[str, FeedState]:
        async with self._sessions() as session:
            rows = (await session.scalars(select(ReferenceFeed))).all()
        return {
            r.name: FeedState(
                name=r.name,
                version=r.version,
                rows=r.rows,
                origin=r.origin,
                loaded_at=r.loaded_at,
                checked_at=r.checked_at,
            )
            for r in rows
        }

    async def replace(
        self, feed: str, rows: Sequence[dict[str, object]], *, version: str, origin: str
    ) -> None:
        """All rows of a feed in one transaction: readers see either the old set or the new."""
        table = _FEED_TABLES[feed]
        now = self._clock()
        async with self._sessions.begin() as session:
            await session.execute(delete(table))
            for start in range(0, len(rows), _INSERT_CHUNK):
                await session.execute(insert(table), list(rows[start : start + _INSERT_CHUNK]))
            await session.merge(
                ReferenceFeed(
                    name=feed,
                    version=version,
                    rows=len(rows),
                    origin=origin,
                    loaded_at=now,
                    checked_at=now,
                )
            )

    async def mark_checked(self, feed: str) -> None:
        """A download found nothing newer: do not try again before the next day."""
        async with self._sessions.begin() as session:
            row = await session.get(ReferenceFeed, feed)
            if row is not None:
                row.checked_at = self._clock()

    async def lookup(self, cves: Iterable[str]) -> dict[str, CveInfo]:
        wanted = sorted(set(cves))
        info = {cve: CveInfo(cve=cve) for cve in wanted}
        async with self._sessions() as session:
            for start in range(0, len(wanted), _LOOKUP_CHUNK):
                chunk = wanted[start : start + _LOOKUP_CHUNK]
                for kev in await session.scalars(select(KevEntry).where(KevEntry.cve.in_(chunk))):
                    info[kev.cve] = info[kev.cve].model_copy(
                        update={
                            "kev": True,
                            "kev_added": kev.date_added,
                            "kev_ransomware": kev.ransomware,
                            "kev_name": kev.name,
                        }
                    )
                for epss in await session.scalars(
                    select(EpssScore).where(EpssScore.cve.in_(chunk))
                ):
                    info[epss.cve] = info[epss.cve].model_copy(
                        update={"epss": epss.epss, "epss_percentile": epss.percentile}
                    )
        # Only CVEs the reference data knows: an unknown one is simply absent.
        return {cve: i for cve, i in info.items() if i.kev or i.epss is not None}

    async def attack(self, families: Iterable[str], techniques: Iterable[str]) -> AttackInfo | None:
        """ATT&CK profiles of the named families and the techniques sources listed, with their
        tactics; None until the feed is loaded. Families ATT&CK does not describe are absent."""
        keys = {name: key for name in families if (key := family_key(name))}
        async with self._sessions() as session:
            feed = await session.get(ReferenceFeed, "attack")
            if feed is None:
                return None
            tactics = await session.scalars(select(AttackEntry).where(AttackEntry.kind == "tactic"))
            found = await _entries(session, "name", set(keys.values()))
            ids = {key: str(row.data["software"]) for key, row in found.items()}
            software = await _entries(session, "software", set(ids.values()))
            wanted = set(techniques) | {
                str(t) for row in software.values() for t in row.data.get("techniques") or []
            }
            rows = await _entries(session, "technique", wanted)
            return AttackInfo(
                version=feed.version,
                tactics=[
                    AttackTactic(
                        id=str(t.data.get("id") or ""),
                        shortname=t.key.removeprefix("tactic:"),
                        name=t.name or "",
                    )
                    for t in sorted(tactics, key=lambda t: int(t.data.get("position") or 0))
                ],
                families={
                    name: AttackFamily(
                        id=sid,
                        name=row.name or sid,
                        aliases=list(row.data.get("aliases") or []),
                        techniques=list(row.data.get("techniques") or []),
                    )
                    for name, key in keys.items()
                    if (sid := ids.get(key)) and (row := software.get(sid))
                },
                techniques={
                    tid: AttackTechniqueInfo(
                        id=tid, name=row.name or tid, tactics=list(row.data.get("tactics") or [])
                    )
                    for tid, row in sorted(rows.items())
                },
            )


async def _entries(session: AsyncSession, kind: str, ids: set[str]) -> dict[str, AttackEntry]:
    """ATT&CK rows of one kind by id (family key, S…, T…)."""
    wanted = sorted(f"{kind}:{i}" for i in ids)
    found: dict[str, AttackEntry] = {}
    for start in range(0, len(wanted), _LOOKUP_CHUNK):
        chunk = wanted[start : start + _LOOKUP_CHUNK]
        for row in await session.scalars(select(AttackEntry).where(AttackEntry.key.in_(chunk))):
            found[row.key.removeprefix(f"{kind}:")] = row
    return found
