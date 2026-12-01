"""Fan-out of IOC lookups across sources (TZ F-EN-1…F-EN-5, NF-R-1).

Results are yielded as soon as each (IOC, source) pair completes — the API streams them
to the UI over SSE. A slow or failing source never blocks or breaks the others.
"""

import asyncio
import logging
import time
from collections.abc import AsyncGenerator, Callable, Collection, Sequence

import httpx

from majesticti.connectors.base import Connector
from majesticti.core.cache import ResultCache
from majesticti.core.models import Ioc, SourceResult, SourceVerdict
from majesticti.core.quota import QuotaTracker

logger = logging.getLogger(__name__)

CACHEABLE = frozenset(
    {
        SourceVerdict.MALICIOUS,
        SourceVerdict.SUSPICIOUS,
        SourceVerdict.BENIGN,
        SourceVerdict.UNRATED,
        SourceVerdict.NOT_FOUND,
    }
)


# Error codes (Connector.lookup / timeout) that mean "the source is down", not "bad answer".
OUTAGE_CODES = frozenset({"timeout", "unavailable", "network"})


class CircuitBreaker:
    """Stops asking a source after `threshold` outages in a row, for `cooldown` seconds.

    Without it, a source that is down costs its full timeout on every IOC: twenty domains
    against an overloaded crt.sh meant five minutes of waiting. Any real answer resets the
    count; after the cooldown the source is tried again.
    """

    def __init__(
        self,
        threshold: int = 3,
        cooldown: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._threshold = threshold
        self._cooldown = cooldown
        self._clock = clock
        self._failures: dict[str, int] = {}
        self._open_until: dict[str, float] = {}

    def is_open(self, source: str) -> bool:
        until = self._open_until.get(source)
        return until is not None and self._clock() < until

    def record(self, result: SourceResult) -> None:
        code = str(result.details.get("error") or "")
        outage = result.verdict is SourceVerdict.ERROR and (
            code in OUTAGE_CODES or code.startswith("http_5")
        )
        if not outage:
            self._failures.pop(result.source, None)
            return
        failures = self._failures.get(result.source, 0) + 1
        if failures >= self._threshold:
            self._open_until[result.source] = self._clock() + self._cooldown
            failures = 0
            logger.warning("source %s is failing, skipped for %.0fs", result.source, self._cooldown)
        self._failures[result.source] = failures


class Orchestrator:
    def __init__(
        self,
        connectors: Sequence[Connector],
        client: httpx.AsyncClient,
        cache: ResultCache,
        quota: QuotaTracker,
        default_timeout: float,
        breaker: CircuitBreaker | None = None,
    ) -> None:
        self.connectors = [c for c in connectors if c.configured]
        self._client = client
        self._cache = cache
        self._quota = quota
        self._default_timeout = default_timeout
        self._breaker = breaker or CircuitBreaker()
        self._semaphores = {c.name: asyncio.Semaphore(c.max_concurrency) for c in self.connectors}

    def plan(
        self, iocs: Sequence[Ioc], sources: Collection[str] | None = None
    ) -> list[tuple[Ioc, Connector]]:
        """Every (IOC, source) pair to query: only passive, configured, supporting sources."""
        return [
            (ioc, c)
            for ioc in iocs
            for c in self.connectors
            if c.passive and c.supports(ioc) and (sources is None or c.name in sources)
        ]

    async def run(
        self,
        iocs: Sequence[Ioc],
        *,
        sources: Collection[str] | None = None,
        use_cache: bool = True,
        store_cache: bool = True,
    ) -> AsyncGenerator[SourceResult, None]:
        """`use_cache=False` skips reading the cache ("refresh"); `store_cache=False` leaves no
        trace in it (private checks: the cache would show the IOC was looked up)."""
        tasks = [
            asyncio.create_task(self._check(ioc, c, use_cache=use_cache, store_cache=store_cache))
            for ioc, c in self.plan(iocs, sources)
        ]
        try:
            for next_done in asyncio.as_completed(tasks):
                yield await next_done
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _check(
        self, ioc: Ioc, connector: Connector, *, use_cache: bool, store_cache: bool
    ) -> SourceResult:
        try:
            use_cache = use_cache and connector.cacheable
            store_cache = store_cache and connector.cacheable
            if use_cache and (cached := await self._cache.get(connector.name, ioc)) is not None:
                return cached
            async with self._semaphores[connector.name]:
                # Checked after the queue: requests waiting behind failures skip too.
                if self._breaker.is_open(connector.name):
                    return connector.error(
                        ioc,
                        "Источник временно недоступен: пропущен после нескольких сбоев подряд, "
                        "повторим через несколько минут",
                        "circuit_open",
                    )
                # Quota is counted only for real requests, never for cache hits.
                if connector.daily_limit is not None and not await self._quota.try_acquire(
                    connector.name, connector.daily_limit
                ):
                    return connector.result(
                        ioc,
                        SourceVerdict.QUOTA_EXCEEDED,
                        summary="Исчерпан дневной лимит запросов к источнику",
                        details={"error": "daily_limit"},
                    )
                # The timeout starts when the request starts, not while waiting in the queue.
                timeout = connector.timeout or self._default_timeout
                try:
                    result = await asyncio.wait_for(
                        connector.lookup(ioc, self._client), timeout=timeout
                    )
                except TimeoutError:
                    result = connector.error(ioc, "Таймаут ответа источника", "timeout")
                self._breaker.record(result)
            if store_cache and result.verdict in CACHEABLE:
                await self._cache.set(result, connector.cache_ttl_for(ioc))
            return result
        except Exception:
            logger.exception("orchestration failed for source %s", connector.name)
            return connector.error(ioc, "Внутренняя ошибка при опросе источника", "internal")
