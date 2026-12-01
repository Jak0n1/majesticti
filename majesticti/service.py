"""Check workflow: extract → fan out → aggregate → (optionally) persist.

Used by the REST API and the UI. Private checks and MTI_HISTORY_ENABLED=false write
nothing to the database (TZ F-HS-2); the pasted text itself is never stored.
"""

import hashlib
import uuid
from collections.abc import AsyncGenerator, Callable, Collection
from contextlib import aclosing
from datetime import datetime

from pydantic import BaseModel

from majesticti.core.allowlist import Allowlist
from majesticti.core.cache import utcnow
from majesticti.core.extract import DEFAULT_MAX_IOCS, ExtractionResult, extract
from majesticti.core.models import AggregateResult, Ioc, SourceResult
from majesticti.core.orchestrator import Orchestrator
from majesticti.core.verdict import aggregate
from majesticti.db.repo import HistoryRepo


class PreparedCheck(BaseModel):
    id: str
    created_at: datetime
    case_tag: str | None
    private: bool
    extraction: ExtractionResult
    persisted: bool
    user_id: int | None = None  # who started it (None when auth is off)
    username: str | None = None


class CheckEvent(BaseModel):
    """One source answered for one IOC; `aggregate` is the IOC's verdict so far."""

    check_id: str
    result: SourceResult
    aggregate: AggregateResult


class CheckService:
    def __init__(
        self,
        orchestrator: Orchestrator,
        history: HistoryRepo | None,
        *,
        allowlist: Allowlist | None = None,
        max_iocs: int = DEFAULT_MAX_IOCS,
        history_enabled: bool = True,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._orchestrator = orchestrator
        self._history = history if history_enabled else None
        self._allowlist = allowlist
        self._max_iocs = max_iocs
        self._clock = clock

    async def prepare(
        self,
        text: str,
        *,
        case_tag: str | None = None,
        private: bool = False,
        user_id: int | None = None,
        username: str | None = None,
        url_hosts: bool = False,
    ) -> PreparedCheck:
        """Extract IOCs and register the check. Raises InputTooLargeError."""
        extraction = extract(text, max_iocs=self._max_iocs, url_hosts=url_hosts)
        case_tag = (case_tag or "").strip() or None
        prepared = PreparedCheck(
            id=str(uuid.uuid4()),
            created_at=self._clock(),
            case_tag=case_tag,
            private=private,
            extraction=extraction,
            persisted=self._history is not None and not private,
            user_id=user_id,
            username=username,
        )
        if prepared.persisted and self._history is not None:
            await self._history.create_check(
                prepared.id,
                created_at=prepared.created_at,
                case_tag=case_tag,
                input_hash=hashlib.sha256(text.encode("utf-8")).hexdigest(),
                iocs=extraction.iocs,
                user_id=user_id,
            )
        return prepared

    def aggregate(self, ioc: Ioc, results: list[SourceResult]) -> AggregateResult:
        return aggregate(ioc, results, self._allowlist)

    def plan_size(self, prepared: PreparedCheck, sources: Collection[str] | None = None) -> int:
        """How many source answers run() will yield — for "N of M" progress in the UI."""
        return len(self._orchestrator.plan(prepared.extraction.iocs, sources))

    async def run(
        self,
        prepared: PreparedCheck,
        *,
        sources: Collection[str] | None = None,
        use_cache: bool = True,
    ) -> AsyncGenerator[CheckEvent, None]:
        by_ioc: dict[Ioc, list[SourceResult]] = {ioc: [] for ioc in prepared.extraction.iocs}
        history = self._history if prepared.persisted else None
        results = self._orchestrator.run(
            prepared.extraction.iocs,
            sources=sources,
            use_cache=use_cache,
            store_cache=not prepared.private,
        )
        try:
            # aclosing: when this generator is closed early (SSE client gone, shutdown), the
            # orchestrator's is closed with it and its source tasks are cancelled right here.
            # `async for` alone leaves them running until the garbage collector finalizes the
            # generator — at a random moment, possibly after the database is gone (hang).
            async with aclosing(results):
                async for result in results:
                    by_ioc[result.ioc].append(result)
                    if history is not None:
                        await history.add_result(prepared.id, result)
                    yield CheckEvent(
                        check_id=prepared.id,
                        result=result,
                        aggregate=self.aggregate(result.ioc, by_ioc[result.ioc]),
                    )
        finally:
            if history is not None:
                await history.set_aggregates(
                    prepared.id, [self.aggregate(ioc, rs) for ioc, rs in by_ioc.items()]
                )
