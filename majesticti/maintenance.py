"""Housekeeping (TZ F-HS-3): drop checks older than MTI_HISTORY_DAYS and expired cache.

Runs at startup and then every few hours inside the app — no cron needed. Reports and
accounts are never touched.
"""

import asyncio
import logging
from collections.abc import Callable
from datetime import datetime, timedelta

from pydantic import BaseModel

from majesticti.core.cache import utcnow
from majesticti.db.repo import HistoryRepo, SqlCache

logger = logging.getLogger(__name__)

INTERVAL = 6 * 3600.0


class Cleanup(BaseModel):
    checks: int
    cache_entries: int


async def housekeeping(
    history: HistoryRepo,
    cache: SqlCache,
    *,
    history_days: int,
    clock: Callable[[], datetime] = utcnow,
) -> Cleanup:
    checks = (
        await history.purge_older_than(clock() - timedelta(days=history_days))
        if history_days > 0
        else 0
    )
    return Cleanup(checks=checks, cache_entries=await cache.purge_expired())


async def housekeeping_loop(
    history: HistoryRepo, cache: SqlCache, *, history_days: int, interval: float = INTERVAL
) -> None:
    while True:
        try:
            done = await housekeeping(history, cache, history_days=history_days)
            if done.checks or done.cache_entries:
                logger.info(
                    "housekeeping: removed %d checks, %d cache entries",
                    done.checks,
                    done.cache_entries,
                )
        except Exception:  # never let cleanup take the app down; try again later
            logger.exception("housekeeping failed")
        await asyncio.sleep(interval)
