"""Running checks: each check runs as a background task, independent of any client.

POST /check starts the task; any number of SSE streams (and GET /check/{id}) read its
events. A late subscriber first gets every event so far, then follows live ones. Finished
runs stay in memory for `retention` so private checks (never written to the database) can
still be viewed and exported for a while.
"""

import asyncio
import logging
from collections.abc import AsyncGenerator, AsyncIterator, Callable
from contextlib import aclosing
from datetime import datetime, timedelta

from majesticti.core.cache import utcnow
from majesticti.service import CheckEvent, PreparedCheck

logger = logging.getLogger(__name__)

DEFAULT_RETENTION = timedelta(hours=1)
MAX_RUNS = 500


class CheckRun:
    def __init__(self, prepared: PreparedCheck, expected: int) -> None:
        self.prepared = prepared
        self.expected = expected  # source answers planned
        self.events: list[CheckEvent] = []
        self.done = False
        self.failed = False
        self.finished_at: datetime | None = None
        self._changed = asyncio.Condition()
        self.task: asyncio.Task[None] | None = None

    async def consume(
        self, stream: AsyncGenerator[CheckEvent, None], clock: Callable[[], datetime]
    ) -> None:
        try:
            # aclosing: on cancellation the service's `finally` (saving aggregates) still runs
            async with aclosing(stream):
                async for event in stream:
                    async with self._changed:
                        self.events.append(event)
                        self._changed.notify_all()
        except asyncio.CancelledError:
            raise
        except Exception:
            # Sources never raise (Connector.lookup); this is the database or a bug.
            logger.exception("check %s failed", self.prepared.id)
            self.failed = True
        finally:
            self.done = True
            self.finished_at = clock()
            async with self._changed:
                self._changed.notify_all()

    async def follow(self) -> AsyncIterator[CheckEvent]:
        """Every event so far, then live ones until the run is done."""
        sent = 0
        while True:
            async with self._changed:
                await self._changed.wait_for(
                    lambda sent=sent: len(self.events) > sent or self.done  # type: ignore[misc]
                )
                batch = self.events[sent:]
                finished = self.done
            for event in batch:
                yield event
            sent += len(batch)
            if finished and sent == len(self.events):
                return


class RunRegistry:
    def __init__(
        self,
        *,
        retention: timedelta = DEFAULT_RETENTION,
        max_runs: int = MAX_RUNS,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._runs: dict[str, CheckRun] = {}
        self._retention = retention
        self._max_runs = max_runs
        self._clock = clock

    def start(
        self, prepared: PreparedCheck, stream: AsyncGenerator[CheckEvent, None], expected: int
    ) -> CheckRun:
        self._evict()
        run = CheckRun(prepared, expected)
        run.task = asyncio.create_task(run.consume(stream, self._clock))
        self._runs[prepared.id] = run
        return run

    def get(self, check_id: str) -> CheckRun | None:
        return self._runs.get(check_id)

    def _evict(self) -> None:
        """Drop finished runs past retention; if still full, the oldest finished ones."""
        cutoff = self._clock() - self._retention
        finished = sorted(
            ((r.finished_at, r.prepared.id) for r in self._runs.values() if r.finished_at),
        )
        for finished_at, check_id in finished:
            if finished_at < cutoff or len(self._runs) >= self._max_runs:
                del self._runs[check_id]

    async def aclose(self) -> None:
        tasks = [r.task for r in self._runs.values() if r.task is not None and not r.task.done()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
