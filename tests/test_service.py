import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from fakes import make_connector
from sqlalchemy import text

from majesticti.core.allowlist import Allowlist
from majesticti.core.extract import InputTooLargeError
from majesticti.core.models import AggregateVerdict, IocType, SourceVerdict, Trust
from majesticti.core.orchestrator import Orchestrator
from majesticti.db.engine import make_engine, make_sessionmaker, upgrade
from majesticti.db.repo import HistoryRepo, Sessions, SqlCache, SqlQuota
from majesticti.service import CheckEvent, CheckService

TEXT = "C2 evil-c2.ru и 8.8.8.8, хэш d41d8cd98f00b204e9800998ecf8427e, внутренний 10.0.0.1"
TABLES = ("checks", "iocs", "check_iocs", "source_results")


@pytest.fixture
async def sessions(tmp_path: Path) -> AsyncIterator[Sessions]:
    url = f"sqlite+aiosqlite:///{tmp_path / 'svc.db'}"
    await upgrade(url)
    engine = make_engine(url)
    yield make_sessionmaker(engine)
    await engine.dispose()


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient() as c:
        yield c


def build_service(
    sessions: Sessions, client: httpx.AsyncClient, *, history_enabled: bool = True, **kw: object
) -> CheckService:
    bad = make_connector(
        "urlhaus",
        verdict=SourceVerdict.MALICIOUS,
        trust=Trust.HIGH,
        supported_types=frozenset({IocType.DOMAIN}),
    )
    neutral = make_connector("otx", verdict=SourceVerdict.NOT_FOUND)
    orchestrator = Orchestrator(
        [bad, neutral], client, SqlCache(sessions), SqlQuota(sessions), default_timeout=1
    )
    return CheckService(
        orchestrator,
        HistoryRepo(sessions),
        history_enabled=history_enabled,
        **kw,  # type: ignore[arg-type]
    )


async def counts(sessions: Sessions) -> dict[str, int]:
    async with sessions() as session:
        return {
            t: (await session.execute(text(f"SELECT count(*) FROM {t}"))).scalar() or 0  # noqa: S608
            for t in TABLES
        }


async def run_all(service: CheckService, text_: str, **kw: object) -> tuple[str, list[CheckEvent]]:
    prepared = await service.prepare(text_, **kw)  # type: ignore[arg-type]
    return prepared.id, [e async for e in service.run(prepared)]


async def test_check_is_persisted_with_final_aggregates(
    sessions: Sessions, client: httpx.AsyncClient
) -> None:
    service = build_service(sessions, client)
    check_id, events = await run_all(service, TEXT, case_tag="  INC-7 ")
    # 3 IOCs: domain → 2 sources, ip → 1, md5 → 1
    assert len(events) == 4
    record = await HistoryRepo(sessions).get_check(check_id)
    assert record is not None and record.case_tag == "INC-7"
    verdicts = {i.ioc.value: i.aggregate for i in record.iocs}
    assert verdicts == {
        "evil-c2.ru": AggregateVerdict.MALICIOUS,
        "8.8.8.8": AggregateVerdict.UNKNOWN,
        "d41d8cd98f00b204e9800998ecf8427e": AggregateVerdict.UNKNOWN,
    }
    assert len(record.results) == 4


async def test_events_carry_running_aggregate(
    sessions: Sessions, client: httpx.AsyncClient
) -> None:
    service = build_service(sessions, client)
    _, events = await run_all(service, "evil-c2.ru")
    assert events[-1].aggregate.verdict is AggregateVerdict.MALICIOUS
    assert {e.result.source for e in events} == {"urlhaus", "otx"}


async def test_private_check_writes_nothing(sessions: Sessions, client: httpx.AsyncClient) -> None:
    service = build_service(sessions, client)
    _, events = await run_all(service, TEXT, private=True)
    assert len(events) == 4
    assert await counts(sessions) == dict.fromkeys(TABLES, 0)
    async with sessions() as session:  # no trace in the cache either
        assert (await session.execute(text("SELECT count(*) FROM cache_entries"))).scalar() == 0


async def test_history_disabled_writes_nothing(
    sessions: Sessions, client: httpx.AsyncClient
) -> None:
    service = build_service(sessions, client, history_enabled=False)
    prepared = await service.prepare(TEXT)
    assert not prepared.persisted
    _ = [e async for e in service.run(prepared)]
    assert await counts(sessions) == dict.fromkeys(TABLES, 0)


async def test_allowlist_and_skipped(sessions: Sessions, client: httpx.AsyncClient) -> None:
    allow = Allowlist.model_validate({"networks": ["8.8.8.0/24"]})
    service = build_service(sessions, client, allowlist=allow)
    prepared = await service.prepare(TEXT)
    assert [s.value for s in prepared.extraction.skipped] == ["10.0.0.1"]
    events = [e async for e in service.run(prepared)]
    ip_event = next(e for e in events if e.result.ioc.value == "8.8.8.8")
    assert ip_event.aggregate.verdict is AggregateVerdict.BENIGN


async def test_input_limits(sessions: Sessions, client: httpx.AsyncClient) -> None:
    service = build_service(sessions, client, max_iocs=1)
    prepared = await service.prepare(TEXT)
    assert len(prepared.extraction.iocs) == 1
    with pytest.raises(InputTooLargeError):
        await service.prepare("a" * (1024 * 1024 + 1))


async def test_interrupted_run_still_saves_aggregates(
    sessions: Sessions, client: httpx.AsyncClient
) -> None:
    service = build_service(sessions, client)
    prepared = await service.prepare(TEXT)
    stream = service.run(prepared)
    await anext(stream)
    await stream.aclose()  # e.g. browser closed the SSE connection
    record = await HistoryRepo(sessions).get_check(prepared.id)
    assert record is not None and all(i.aggregate is not None for i in record.iocs)


async def test_closing_the_stream_stops_the_sources(
    sessions: Sessions, client: httpx.AsyncClient
) -> None:
    """Closing the stream cancels the source lookups right there. Left to the garbage
    collector, the orchestrator's generator was finalized at a random moment — in tests
    sometimes after the database fixture was gone, and the cancelled tasks hung forever."""
    fast = make_connector("urlhaus", verdict=SourceVerdict.MALICIOUS, trust=Trust.HIGH)
    slow = make_connector("otx", delay=60)
    orchestrator = Orchestrator(
        [fast, slow], client, SqlCache(sessions), SqlQuota(sessions), default_timeout=120
    )
    saved_after_cancel: list[bool] = []

    class History(HistoryRepo):
        async def set_aggregates(self, *args: object, **kw: object) -> None:
            saved_after_cancel.append(slow.cancelled)
            await super().set_aggregates(*args, **kw)  # type: ignore[arg-type]

    service = CheckService(orchestrator, History(sessions))
    prepared = await service.prepare(TEXT)
    stream = service.run(prepared)
    await anext(stream)  # a fast answer arrived; `slow` is still being queried
    assert slow.active
    await stream.aclose()
    # The lookups were cancelled before the aggregates were saved, not whenever the garbage
    # collector got to the orchestrator's generator.
    assert saved_after_cancel == [True]
    lookups = [
        t
        for t in asyncio.all_tasks()
        if getattr(t.get_coro(), "__qualname__", "") == "Orchestrator._check"
    ]
    assert lookups == []
