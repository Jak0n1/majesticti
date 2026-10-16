"""Daily request quotas per source (TZ F-EN-5, §5.6). Days are counted in UTC."""

import asyncio
from collections.abc import Callable
from datetime import date
from typing import Protocol

from majesticti.core.cache import utcnow


def utc_today() -> date:
    return utcnow().date()


class QuotaTracker(Protocol):
    async def try_acquire(self, source: str, limit: int) -> bool:
        """Count one request against today's limit; False if the limit is reached."""
        ...

    async def used(self, source: str) -> int: ...


class MemoryQuota:
    def __init__(self, today: Callable[[], date] = utc_today) -> None:
        self._today = today
        self._used: dict[tuple[str, date], int] = {}
        self._lock = asyncio.Lock()

    async def try_acquire(self, source: str, limit: int) -> bool:
        async with self._lock:
            key = (source, self._today())
            if self._used.get(key, 0) >= limit:
                return False
            self._used[key] = self._used.get(key, 0) + 1
            return True

    async def used(self, source: str) -> int:
        return self._used.get((source, self._today()), 0)
