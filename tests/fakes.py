"""Test doubles for connectors."""

import asyncio
from typing import Any

import httpx

from majesticti.connectors.base import Connector
from majesticti.core.models import Ioc, IocType, SourceResult, SourceVerdict


class FakeConnector(Connector):
    """Configurable fake. Behaviour is set per instance; ClassVars via make_connector()."""

    name = "fake"
    title = "Fake"
    supported_types = frozenset(IocType)

    def __init__(self, api_key: str | None = None, daily_limit: int | None = None) -> None:
        super().__init__(api_key=api_key, daily_limit=daily_limit)
        self.verdict = SourceVerdict.NOT_FOUND
        self.delay = 0.0
        self.exc: BaseException | None = None
        self.calls = 0
        self.active = 0
        self.max_active = 0
        self.cancelled = False

    async def query(self, ioc: Ioc, client: httpx.AsyncClient) -> SourceResult:
        self.calls += 1
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            await asyncio.sleep(self.delay)
        except asyncio.CancelledError:
            self.cancelled = True
            raise
        finally:
            self.active -= 1
        if self.exc is not None:
            raise self.exc
        return self.result(ioc, self.verdict, summary=f"{self.name} says {self.verdict}")


def make_connector(
    name: str = "fake",
    *,
    verdict: SourceVerdict = SourceVerdict.NOT_FOUND,
    delay: float = 0.0,
    exc: BaseException | None = None,
    api_key: str | None = None,
    daily_limit: int | None = None,
    **classvars: Any,
) -> FakeConnector:
    cls = type(f"Fake_{name}", (FakeConnector,), {"name": name, "title": name, **classvars})
    connector: FakeConnector = cls(api_key=api_key, daily_limit=daily_limit)
    connector.verdict = verdict
    connector.delay = delay
    connector.exc = exc
    return connector
