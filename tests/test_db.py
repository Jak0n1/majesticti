import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from fakes import make_connector
from sqlalchemy import inspect, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncEngine

from majesticti.core.models import (
    AggregateResult,
    AggregateVerdict,
    Ioc,
    IocType,
    RelatedObject,
    SourceVerdict,
)
from majesticti.db.engine import alembic_config, make_engine, make_sessionmaker, upgrade
from majesticti.db.models import Base
from majesticti.db.repo import HistoryRepo, Sessions, SqlCache, SqlQuota

IP = Ioc(value="8.8.8.8", type=IocType.IPV4)
DOMAIN = Ioc(value="evil.ru", type=IocType.DOMAIN)
T0 = datetime(2026, 10, 16, 12, 0, tzinfo=UTC)


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    return f"sqlite+aiosqlite:///{tmp_path / 'nested' / 'test.db'}"


@pytest.fixture
async def engine(db_url: str) -> AsyncIterator[AsyncEngine]:
    await upgrade(db_url)
    engine = make_engine(db_url)
    yield engine
    await engine.dispose()


@pytest.fixture
def sessions(engine: AsyncEngine) -> Sessions:
    return make_sessionmaker(engine)


# --- Migrations / engine -------------------------------------------------------------


async def test_migrations_match_models(engine: AsyncEngine) -> None:
    def diff(sync_conn: Connection) -> list[object]:
        return list(compare_metadata(MigrationContext.configure(sync_conn), Base.metadata))

    async with engine.connect() as conn:
        assert await conn.run_sync(diff) == []


async def test_downgrade_to_base(db_url: str, engine: AsyncEngine) -> None:
    await asyncio.to_thread(command.downgrade, alembic_config(db_url), "base")
    async with engine.connect() as conn:
        tables = await conn.run_sync(lambda c: inspect(c).get_table_names())
    assert tables == ["alembic_version"]


async def test_sqlite_pragmas(engine: AsyncEngine) -> None:
    async with engine.connect() as conn:
        assert (await conn.execute(text("PRAGMA foreign_keys"))).scalar() == 1
        assert (await conn.execute(text("PRAGMA journal_mode"))).scalar() == "wal"


# --- Cache ---------------------------------------------------------------------------------


async def test_sql_cache_roundtrip_and_expiry(sessions: Sessions) -> None:
    now = T0
    cache = SqlCache(sessions, clock=lambda: now)
    src = make_connector("opentip")
    result = src.result(
        DOMAIN,
        SourceVerdict.SUSPICIOUS,
        summary="Оранжевая зона",
        tags=["untrusted"],
        related=[RelatedObject(value="1.2.3.4", kind="ip", verdict=SourceVerdict.MALICIOUS)],
        raw={"secret": "not stored"},
    )
    assert await cache.get("opentip", DOMAIN) is None
    await cache.set(result, timedelta(hours=1))
    await cache.set(result, timedelta(hours=1))  # upsert, not a duplicate
    cached = await cache.get("opentip", DOMAIN)
    assert cached is not None and cached.from_cache and cached.raw is None
    assert cached.related[0].verdict is SourceVerdict.MALICIOUS
    assert cached.fetched_at.tzinfo is not None
    now = T0 + timedelta(hours=2)
    assert await cache.get("opentip", DOMAIN) is None
    assert await cache.purge_expired() == 1


async def test_sql_cache_concurrent_writes(sessions: Sessions) -> None:
    """Two checks of one IOC finish together: both store the answer, neither fails."""
    cache = SqlCache(sessions, clock=lambda: T0)
    src = make_connector("otx")
    iocs = [Ioc(value=f"c2-{i}.example.com", type=IocType.DOMAIN) for i in range(10)]
    for ioc in iocs:  # a fresh key each time: both writers find no row and insert
        result = src.result(ioc, SourceVerdict.SUSPICIOUS, summary="pulse")
        await asyncio.gather(
            cache.set(result, timedelta(hours=1)), cache.set(result, timedelta(hours=1))
        )
    for ioc in iocs:
        assert await cache.get("otx", ioc) is not None
    # A later write replaces both the answer and its expiry.
    result = src.result(DOMAIN, SourceVerdict.SUSPICIOUS, summary="old")
    await cache.set(result, timedelta(hours=1))
    await cache.set(result.model_copy(update={"summary": "fresh"}), timedelta(hours=3))
    later = await SqlCache(sessions, clock=lambda: T0 + timedelta(hours=2)).get("otx", DOMAIN)
    assert later is not None and later.summary == "fresh"


# --- Quota -----------------------------------------------------------------------------------


async def test_sql_quota_limit_and_rollover(sessions: Sessions) -> None:
    day = date(2026, 10, 16)
    quota = SqlQuota(sessions, today=lambda: day)
    results = await asyncio.gather(*(quota.try_acquire("opentip", 3) for _ in range(5)))
    assert sorted(results) == [False, False, True, True, True]
    assert await quota.used("opentip") == 3
    assert await quota.used("other") == 0
    assert not await quota.try_acquire("zero", 0)
    day = date(2026, 10, 17)
    assert await quota.try_acquire("opentip", 3)
    assert await quota.used("opentip") == 1


# --- History ------------------------------------------------------------------------------


async def test_history_roundtrip(sessions: Sessions) -> None:
    repo = HistoryRepo(sessions)
    await repo.create_check(
        "c1", created_at=T0, case_tag="INC-1", input_hash="h", iocs=[DOMAIN, IP]
    )
    src = make_connector("urlhaus")
    await repo.add_result("c1", src.result(DOMAIN, SourceVerdict.MALICIOUS))
    await repo.add_result("c1", src.result(IP, SourceVerdict.NOT_FOUND))
    await repo.set_aggregates(
        "c1",
        [
            AggregateResult(ioc=DOMAIN, verdict=AggregateVerdict.MALICIOUS, conflict=True),
            AggregateResult(ioc=IP, verdict=AggregateVerdict.UNKNOWN),
        ],
    )
    record = await repo.get_check("c1")
    assert record is not None
    assert record.created_at == T0 and record.case_tag == "INC-1"
    assert [i.ioc for i in record.iocs] == [DOMAIN, IP]  # original order preserved
    assert record.iocs[0].aggregate is AggregateVerdict.MALICIOUS and record.iocs[0].conflict
    assert [r.verdict for r in record.results] == [SourceVerdict.MALICIOUS, SourceVerdict.NOT_FOUND]
    assert await repo.get_check("missing") is None


async def test_add_result_for_unknown_ioc_fails(sessions: Sessions) -> None:
    repo = HistoryRepo(sessions)
    await repo.create_check("c1", created_at=T0, case_tag=None, input_hash="h", iocs=[IP])
    with pytest.raises(LookupError):
        await repo.add_result("c1", make_connector("x").result(DOMAIN, SourceVerdict.NOT_FOUND))


async def test_sightings_cases_and_seen_dates(sessions: Sessions) -> None:
    repo = HistoryRepo(sessions)
    t1 = T0 + timedelta(days=1)
    await repo.create_check("c1", created_at=T0, case_tag="INC-1", input_hash="a", iocs=[DOMAIN])
    await repo.set_aggregates(
        "c1", [AggregateResult(ioc=DOMAIN, verdict=AggregateVerdict.MALICIOUS)]
    )
    await repo.create_check(
        "c2", created_at=t1, case_tag="INC-1", input_hash="b", iocs=[DOMAIN, IP]
    )

    seen = await repo.sightings(DOMAIN, exclude_check="c2")
    assert [(s.check_id, s.aggregate) for s in seen] == [("c1", AggregateVerdict.MALICIOUS)]
    assert [s.check_id for s in await repo.sightings(DOMAIN)] == ["c2", "c1"]
    assert [c.id for c in await repo.case_checks("INC-1")] == ["c1", "c2"]
    assert await repo.case_checks("nope") == []

    async with sessions() as session:
        row = (
            await session.execute(
                text("SELECT first_seen_at, last_seen_at FROM iocs WHERE value = 'evil.ru'")
            )
        ).one()
    assert row[0] != row[1]


async def test_purge_removes_old_checks_and_orphan_iocs(sessions: Sessions) -> None:
    repo = HistoryRepo(sessions)
    await repo.create_check("old", created_at=T0, case_tag=None, input_hash="a", iocs=[DOMAIN, IP])
    await repo.add_result("old", make_connector("x").result(IP, SourceVerdict.NOT_FOUND))
    await repo.create_check(
        "new", created_at=T0 + timedelta(days=100), case_tag=None, input_hash="b", iocs=[IP]
    )
    assert await repo.purge_older_than(T0 + timedelta(days=90)) == 1
    assert await repo.count_checks() == 1
    async with sessions() as session:
        values = (await session.execute(text("SELECT value FROM iocs"))).scalars().all()
        results = (await session.execute(text("SELECT count(*) FROM source_results"))).scalar()
    assert values == ["8.8.8.8"] and results == 0


async def test_naive_datetimes_are_rejected(sessions: Sessions) -> None:
    repo = HistoryRepo(sessions)
    with pytest.raises(Exception, match="naive datetime"):
        await repo.create_check(
            "c", created_at=datetime(2026, 1, 1), case_tag=None, input_hash="h", iocs=[]
        )
