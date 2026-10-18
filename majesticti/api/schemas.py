"""Request and response bodies of the REST API (TZ §6.5)."""

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field

from majesticti.core.models import (
    AggregateResult,
    Ioc,
    IocType,
    SkippedIoc,
    SourceResult,
    Trust,
)
from majesticti.db.repo import Sighting


class ExtractRequest(BaseModel):
    input: str = Field(description="IOC, list or free text (up to 1 MB)")


class ExtractResponse(BaseModel):
    iocs: list[Ioc]
    skipped: list[SkippedIoc]


class CheckRequest(BaseModel):
    input: str = Field(description="IOC, list or free text (up to 1 MB)")
    case_tag: str | None = Field(default=None, max_length=100)  # checks.case_tag column
    sources: list[str] | None = Field(default=None, description="only these sources")
    private: bool = Field(default=False, description="do not store in history")
    no_cache: bool = Field(default=False, description="ignore cached answers")


class CheckCreated(BaseModel):
    check_id: str
    status_url: str
    stream_url: str
    expected: int = Field(description="source answers planned")
    iocs: list[Ioc]
    skipped: list[SkippedIoc]


class CheckStatus(StrEnum):
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class IocState(BaseModel):
    ioc: Ioc
    defanged: str
    aggregate: AggregateResult
    results: list[SourceResult]


class CheckState(BaseModel):
    id: str
    created_at: datetime
    case_tag: str | None
    private: bool
    status: CheckStatus
    username: str | None = Field(default=None, description="who started the check")
    expected: int
    received: int
    iocs: list[IocState]
    skipped: list[SkippedIoc] = Field(description="known only while the check is in memory")


class StreamDone(BaseModel):
    check_id: str
    status: CheckStatus


class IocHistory(BaseModel):
    ioc: Ioc
    defanged: str
    sightings: list[Sighting]
    cached: list[SourceResult] = Field(description="unexpired cached answers, no new queries")


class SourceInfo(BaseModel):
    name: str
    title: str
    supported_types: list[IocType]
    trust: Trust
    passive: bool
    key_required: bool
    configured: bool = Field(description="key set (or not needed)")
    disabled: bool = Field(description="listed in MTI_DISABLED_SOURCES")
    daily_limit: int | None
    used_today: int


class Health(BaseModel):
    status: str
    version: str
    database: str
