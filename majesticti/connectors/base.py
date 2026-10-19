"""Connector contract (TZ §6.3). One source = one module in majesticti/connectors/.

A connector implements `query()` and may raise anything. Callers always use `lookup()`,
which never raises: every failure becomes a SourceResult with an error-type verdict.
"""

import logging
import time
from abc import ABC, abstractmethod
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar

import httpx

from majesticti.core.cache import utcnow
from majesticti.core.http import HostRateLimiter, request
from majesticti.core.models import Ioc, IocType, SourceResult, SourceVerdict, Trust

logger = logging.getLogger(__name__)

_LIMITER = HostRateLimiter()


def _safe_evidence_url(url: str) -> bool:
    lowered = url.strip().lower()
    if lowered.startswith(("https://", "http://")):
        return True
    return url.startswith("/") and not url.startswith(("//", "/\\"))


class SourceUnavailableError(Exception):
    """The source answered, but not usefully (empty body, maintenance page...)."""


class Connector(ABC):
    # --- Declared by each connector -------------------------------------------
    name: ClassVar[str]  # stable id, equals the module name: "urlhaus"
    title: ClassVar[str]  # shown in the UI: "URLhaus (abuse.ch)"
    supported_types: ClassVar[frozenset[IocType]]
    key_setting: ClassVar[str | None] = None  # Settings attribute with the API key
    daily_limit_setting: ClassVar[str | None] = None  # Settings attribute with a daily quota
    trust: ClassVar[Trust] = Trust.MEDIUM
    passive: ClassVar[bool] = True  # False → reveals the IOC to third parties (TZ F-EN-6)
    timeout: ClassVar[float | None] = None  # overrides MTI_SOURCE_TIMEOUT
    cache_ttl: ClassVar[timedelta] = timedelta(hours=24)
    cacheable: ClassVar[bool] = True  # False for local, instant sources that change often
    max_concurrency: ClassVar[int] = 4  # parallel requests to this source within a check
    min_interval: ClassVar[float] = 0.0  # seconds between requests to the same host

    def __init__(self, api_key: str | None = None, daily_limit: int | None = None) -> None:
        self._api_key = api_key
        self.daily_limit = daily_limit

    @property
    def configured(self) -> bool:
        return self.key_setting is None or bool(self._api_key)

    def supports(self, ioc: Ioc) -> bool:
        return ioc.type in self.supported_types

    def cache_ttl_for(self, ioc: Ioc) -> timedelta:
        return self.cache_ttl

    # --- Helpers for implementations ---------------------------------------------

    def result(self, ioc: Ioc, verdict: SourceVerdict, **fields: Any) -> SourceResult:
        # evidence_url comes from third-party data: only http(s) links or our own pages
        # ("/reports/7") reach API clients and exports, never "javascript:" or "data:".
        url = fields.get("evidence_url")
        if url is not None and not _safe_evidence_url(str(url)):
            fields["evidence_url"] = None
        # Sandbox report links are relayed third-party data too, and always external.
        for report in fields.get("sandboxes") or []:
            if report.url is not None and not report.url.strip().lower().startswith(
                ("https://", "http://")
            ):
                report.url = None
        return SourceResult(
            source=self.name,
            ioc=ioc,
            verdict=verdict,
            trust=self.trust,
            fetched_at=utcnow(),
            **fields,
        )

    def error(self, ioc: Ioc, message: str, code: str = "error") -> SourceResult:
        return self.result(ioc, SourceVerdict.ERROR, summary=message, details={"error": code})

    async def _request(
        self, client: httpx.AsyncClient, method: str, url: str, **kwargs: Any
    ) -> httpx.Response:
        return await request(
            client, method, url, limiter=_LIMITER, min_interval=self.min_interval, **kwargs
        )

    # --- Contract --------------------------------------------------------------------

    @abstractmethod
    async def query(self, ioc: Ioc, client: httpx.AsyncClient) -> SourceResult:
        """Ask the source about one IOC. May raise; `lookup()` converts errors."""

    async def lookup(self, ioc: Ioc, client: httpx.AsyncClient) -> SourceResult:
        if not self.supports(ioc):
            return self.result(ioc, SourceVerdict.UNSUPPORTED)
        started = time.perf_counter()
        try:
            result = await self.query(ioc, client)
        except httpx.TimeoutException:
            result = self.error(ioc, "Таймаут ответа источника", "timeout")
        except SourceUnavailableError as exc:
            result = self.error(ioc, f"Источник временно недоступен: {exc}", "unavailable")
        except httpx.HTTPStatusError as exc:
            result = self._http_error(ioc, exc.response.status_code)
        except httpx.TransportError as exc:
            result = self.error(ioc, f"Сетевая ошибка: {type(exc).__name__}", "network")
        except Exception:
            # Message and traceback go through the log secret filter; no key in the result.
            logger.exception("connector %s failed for %s IOC", self.name, ioc.type.value)
            result = self.error(ioc, "Не удалось разобрать ответ источника", "parse")
        latency_ms = int((time.perf_counter() - started) * 1000)
        return result.model_copy(
            update={"source": self.name, "trust": self.trust, "latency_ms": latency_ms}
        )

    def _http_error(self, ioc: Ioc, status: int) -> SourceResult:
        if status == 429:
            return self.result(
                ioc,
                SourceVerdict.QUOTA_EXCEEDED,
                summary="Источник ограничил частоту запросов (HTTP 429)",
                details={"error": "http_429"},
            )
        if status in (401, 403):
            return self.error(ioc, f"Ключ API отклонён источником (HTTP {status})", "auth")
        return self.error(ioc, f"Источник вернул HTTP {status}", f"http_{status}")


class ApiConnector(Connector):
    """A connector split into network I/O and pure parsing.

    `fetch()` returns the decoded source payload (None means "not found"); `parse()` turns
    it into a SourceResult without I/O. Tests feed recorded payloads straight into
    `parse()`, and scripts/record_fixture.py saves what `fetch()` returns.
    """

    @abstractmethod
    async def fetch(self, ioc: Ioc, client: httpx.AsyncClient) -> Any:
        """Query the source and return the decoded payload, or None if not found."""

    @abstractmethod
    def parse(self, ioc: Ioc, data: Any) -> SourceResult:
        """Convert a payload returned by fetch() into a result. Must not do I/O."""

    async def query(self, ioc: Ioc, client: httpx.AsyncClient) -> SourceResult:
        return self.parse(ioc, await self.fetch(ioc, client))

    def now(self) -> datetime:
        """Current time; overridden in tests that check age-based tags."""
        return utcnow()


def parse_datetime(value: object) -> datetime | None:
    """Parse the timestamp formats sources use; naive values are treated as UTC."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().removesuffix(" UTC").replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def short_date(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d") if value else "—"
