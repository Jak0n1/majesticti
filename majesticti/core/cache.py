"""Result cache (TZ F-EN-4). The persistent implementation lives in majesticti.db."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Protocol

from majesticti.core.models import Ioc, SourceResult


def utcnow() -> datetime:
    return datetime.now(UTC)


class ResultCache(Protocol):
    async def get(self, source: str, ioc: Ioc) -> SourceResult | None: ...

    async def set(self, result: SourceResult, ttl: timedelta) -> None: ...


class MemoryCache:
    def __init__(self, clock: Callable[[], datetime] = utcnow) -> None:
        self._clock = clock
        self._items: dict[tuple[str, str, str], tuple[datetime, SourceResult]] = {}

    async def get(self, source: str, ioc: Ioc) -> SourceResult | None:
        key = (source, ioc.type.value, ioc.value)
        entry = self._items.get(key)
        if entry is None:
            return None
        expires_at, result = entry
        if expires_at <= self._clock():
            del self._items[key]
            return None
        return result.model_copy(update={"from_cache": True, "latency_ms": 0})

    async def set(self, result: SourceResult, ttl: timedelta) -> None:
        key = (result.source, result.ioc.type.value, result.ioc.value)
        self._items[key] = (self._clock() + ttl, result)
