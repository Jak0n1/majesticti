import time
from collections.abc import AsyncIterator
from datetime import UTC, date, datetime, timedelta

import httpx
import pytest
from fakes import make_connector

from majesticti.connectors.base import Connector
from majesticti.core.cache import MemoryCache
from majesticti.core.models import Ioc, IocType, SourceResult, SourceVerdict
from majesticti.core.orchestrator import CircuitBreaker, Orchestrator
from majesticti.core.quota import MemoryQuota

IP = Ioc(value="8.8.8.8", type=IocType.IPV4)
HASH = Ioc(value="d41d8cd98f00b204e9800998ecf8427e", type=IocType.MD5)


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient() as c:
        yield c


def orchestrator(
    connectors: list[Connector],
    client: httpx.AsyncClient,
    *,
    cache: MemoryCache | None = None,
    quota: MemoryQuota | None = None,
    timeout: float = 1.0,
) -> Orchestrator:
    return Orchestrator(connectors, client, cache or MemoryCache(), quota or MemoryQuota(), timeout)


async def collect(orch: Orchestrator, iocs: list[Ioc], **kw: object) -> list[SourceResult]:
    return [r async for r in orch.run(iocs, **kw)]  # type: ignore[arg-type]


async def test_results_stream_in_completion_order(client: httpx.AsyncClient) -> None:
    slow = make_connector("slow", delay=0.1)
    fast = make_connector("fast", delay=0.0)
    results = await collect(orchestrator([slow, fast], client), [IP])
    assert [r.source for r in results] == ["fast", "slow"]


async def test_slow_source_times_out_without_blocking_others(client: httpx.AsyncClient) -> None:
    hung = make_connector("hung", delay=5)
    ok = make_connector("ok", verdict=SourceVerdict.MALICIOUS)
    started = time.monotonic()
    results = {
        r.source: r for r in await collect(orchestrator([hung, ok], client, timeout=0.05), [IP])
    }
    assert time.monotonic() - started < 1
    assert results["ok"].verdict is SourceVerdict.MALICIOUS
    assert results["hung"].verdict is SourceVerdict.ERROR
    assert results["hung"].details["error"] == "timeout"
    assert hung.cancelled


async def test_connector_timeout_overrides_default(client: httpx.AsyncClient) -> None:
    patient = make_connector("crtsh", delay=0.1, timeout=1.0)
    [result] = await collect(orchestrator([patient], client, timeout=0.01), [IP])
    assert result.verdict is SourceVerdict.NOT_FOUND


async def test_plan_skips_unconfigured_active_and_unsupported(client: httpx.AsyncClient) -> None:
    unconfigured = make_connector("otx", key_setting="otx_key")
    active = make_connector("sandbox", passive=False)
    hashes = make_connector("bazaar", supported_types=frozenset({IocType.MD5}))
    ips = make_connector("rdap", supported_types=frozenset({IocType.IPV4}))
    orch = orchestrator([unconfigured, active, hashes, ips], client)
    assert [c.name for c in orch.connectors] == ["sandbox", "bazaar", "rdap"]
    plan = [(ioc.value, c.name) for ioc, c in orch.plan([IP, HASH])]
    assert plan == [(IP.value, "rdap"), (HASH.value, "bazaar")]
    assert orch.plan([IP, HASH], sources={"bazaar"}) == [(HASH, hashes)]


async def test_cache_hits_skip_source_and_errors_are_not_cached(
    client: httpx.AsyncClient,
) -> None:
    good = make_connector("good", verdict=SourceVerdict.MALICIOUS)
    bad = make_connector("bad", exc=httpx.ConnectError("down"))
    orch = orchestrator([good, bad], client)
    await collect(orch, [IP])
    second = {r.source: r for r in await collect(orch, [IP])}
    assert second["good"].from_cache and good.calls == 1
    assert not second["bad"].from_cache and bad.calls == 2
    await collect(orch, [IP], use_cache=False)
    assert good.calls == 2


async def test_cache_expires() -> None:
    now = datetime(2026, 10, 16, tzinfo=UTC)
    cache = MemoryCache(clock=lambda: now)
    result = make_connector("x").result(IP, SourceVerdict.NOT_FOUND)
    await cache.set(result, timedelta(hours=1))
    assert (await cache.get("x", IP)) is not None
    now += timedelta(hours=2)
    assert (await cache.get("x", IP)) is None
    assert (await cache.get("x", IP)) is None


async def test_daily_quota(client: httpx.AsyncClient) -> None:
    limited = make_connector("opentip", daily_limit=1)
    quota = MemoryQuota()
    orch = orchestrator([limited], client, quota=quota)
    results = {r.ioc.value: r for r in await collect(orch, [IP, HASH])}
    verdicts = sorted(r.verdict.value for r in results.values())
    assert verdicts == ["not_found", "quota_exceeded"]
    assert limited.calls == 1 and await quota.used("opentip") == 1
    # Cache hit for the already-checked IOC does not consume quota.
    checked = next(v for v in results.values() if v.verdict is SourceVerdict.NOT_FOUND).ioc
    [again] = await collect(orch, [checked])
    assert again.from_cache and await quota.used("opentip") == 1


async def test_quota_resets_next_day() -> None:
    day = date(2026, 10, 16)
    quota = MemoryQuota(today=lambda: day)
    assert await quota.try_acquire("s", 1)
    assert not await quota.try_acquire("s", 1)
    day = date(2026, 10, 17)
    assert await quota.try_acquire("s", 1)


async def test_per_source_concurrency_limit(client: httpx.AsyncClient) -> None:
    src = make_connector("src", delay=0.02, max_concurrency=2)
    iocs = [Ioc(value=f"8.8.8.{i}", type=IocType.IPV4) for i in range(6)]
    results = await collect(orchestrator([src], client), iocs)
    assert len(results) == 6 and src.max_active == 2


async def test_infrastructure_failure_becomes_error_result(client: httpx.AsyncClient) -> None:
    class BrokenCache(MemoryCache):
        async def get(self, source: str, ioc: Ioc) -> SourceResult | None:
            raise RuntimeError("db down")

    src = make_connector("src")
    [result] = await collect(orchestrator([src], client, cache=BrokenCache()), [IP])
    assert result.verdict is SourceVerdict.ERROR and result.details["error"] == "internal"


async def test_closing_stream_cancels_pending_lookups(client: httpx.AsyncClient) -> None:
    slow = make_connector("slow", delay=5)
    fast = make_connector("fast")
    stream = orchestrator([slow, fast], client, timeout=10).run([IP])
    first = await anext(stream)
    await stream.aclose()
    assert first.source == "fast" and slow.cancelled


# --- circuit breaker ------------------------------------------------------------------------

IPS = [Ioc(value=f"8.8.8.{n}", type=IocType.IPV4) for n in range(1, 7)]


def outage(source: str = "s", code: str = "timeout") -> SourceResult:
    return SourceResult(
        source=source,
        ioc=IP,
        verdict=SourceVerdict.ERROR,
        details={"error": code},
        fetched_at=datetime.now(UTC),
    )


async def test_breaker_skips_a_source_that_keeps_failing(client: httpx.AsyncClient) -> None:
    """Twenty domains against a down crt.sh must not cost twenty timeouts."""
    down = make_connector("down", exc=httpx.ConnectError("refused"), max_concurrency=1)
    ok = make_connector("ok", verdict=SourceVerdict.NOT_FOUND)
    results = await collect(orchestrator([down, ok], client), IPS)
    by_code = [r.details.get("error") for r in results if r.source == "down"]
    assert down.calls == 3  # threshold; the rest waited in the queue and were skipped
    assert sorted(by_code) == ["circuit_open"] * 3 + ["network"] * 3
    skipped = next(r for r in results if r.details.get("error") == "circuit_open")
    assert "временно недоступен" in skipped.summary
    assert all(r.verdict is SourceVerdict.NOT_FOUND for r in results if r.source == "ok")


async def test_breaker_reopens_after_cooldown_and_resets_on_success() -> None:
    clock = [0.0]
    breaker = CircuitBreaker(threshold=2, cooldown=60, clock=lambda: clock[0])
    breaker.record(outage())
    breaker.record(outage(code="http_502"))
    assert breaker.is_open("s") and not breaker.is_open("other")
    clock[0] = 61
    assert not breaker.is_open("s")  # tried again after the cooldown
    breaker.record(outage())
    breaker.record(outage().model_copy(update={"verdict": SourceVerdict.NOT_FOUND}))
    breaker.record(outage())
    assert not breaker.is_open("s")  # a real answer in between resets the count


def test_breaker_ignores_errors_that_are_not_outages() -> None:
    breaker = CircuitBreaker(threshold=1)
    for code in ("http_404", "auth", "parse", "api_status", "daily_limit"):
        breaker.record(outage(code=code))
    assert not breaker.is_open("s")
    breaker.record(outage(code="unavailable"))
    assert breaker.is_open("s")
