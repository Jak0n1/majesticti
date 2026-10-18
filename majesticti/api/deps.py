"""Application state shared by the routes (built once in the app lifespan)."""

from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Request

from majesticti.api.runs import RunRegistry
from majesticti.config import Settings
from majesticti.connectors.base import Connector
from majesticti.db.repo import HistoryRepo, Sessions, SqlCache, SqlQuota
from majesticti.service import CheckService


@dataclass(frozen=True)
class AppContext:
    settings: Settings
    connectors: list[Connector]  # every built connector, configured or not
    service: CheckService
    registry: RunRegistry
    history: HistoryRepo  # read even when MTI_HISTORY_ENABLED=false (older checks)
    cache: SqlCache
    quota: SqlQuota
    sessions: Sessions


def get_ctx(request: Request) -> AppContext:
    ctx: AppContext = request.app.state.ctx
    return ctx


Ctx = Annotated[AppContext, Depends(get_ctx)]
