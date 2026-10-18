"""Fan-out of IOC lookups across sources (TZ F-EN-1…F-EN-5, NF-R-1).

Results are yielded as soon as each (IOC, source) pair completes — the API streams them
to the UI over SSE. A slow or failing source never blocks or breaks the others.
"""

import asyncio
import logging
from collections.abc import AsyncIterator, Collection, Sequence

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


class Orchestrator:
    def __init__(
        self,
        connectors: Sequence[Connector],
        client: httpx.AsyncClient,
        cache: ResultCache,
        quota: QuotaTracker,
        default_timeout: float,
    ) -> None:
        self.connectors = [c for c in connectors if c.configured]
        self._client = client
        self._cache = cache
        self._quota = quota
        self._default_timeout = default_timeout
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
    ) -> AsyncIterator[SourceResult]:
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
            if use_cache and (cached := await self._cache.get(connector.name, ioc)) is not None:
                return cached
            async with self._semaphores[connector.name]:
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
                    return connector.error(ioc, "Таймаут ответа источника", "timeout")
            if store_cache and result.verdict in CACHEABLE:
                await self._cache.set(result, connector.cache_ttl_for(ioc))
            return result
        except Exception:
            logger.exception("orchestration failed for source %s", connector.name)
            return connector.error(ioc, "Внутренняя ошибка при опросе источника", "internal")
