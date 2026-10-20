"""Request and response bodies of the REST API (TZ §6.5)."""

from datetime import date, datetime
from enum import StrEnum

from pydantic import BaseModel, Field

from majesticti.core.models import (
    AggregateResult,
    AttackInfo,
    CveInfo,
    Ioc,
    IocType,
    SkippedIoc,
    SourceResult,
    Trust,
)
from majesticti.db.repo import Sighting
from majesticti.reports import ReportSummary, ReportVerdict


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
    url_hosts: bool | None = Field(
        default=None, description="also check URL hosts (default: MTI_CHECK_URL_HOSTS)"
    )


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
    from_url: dict[str, str] = Field(
        default_factory=dict, description="host → URL it was taken from (in-memory checks)"
    )
    cve_info: dict[str, CveInfo] = Field(
        default_factory=dict,
        description="CISA KEV and FIRST EPSS for the CVEs in the results (current reference data)",
    )
    attack: AttackInfo | None = Field(
        default=None,
        description="MITRE ATT&CK for the families and techniques in the results "
        "(current reference data; family profiles, not what a sample did)",
    )


class StreamDone(BaseModel):
    check_id: str
    status: CheckStatus


class IocHistory(BaseModel):
    ioc: Ioc
    defanged: str
    sightings: list[Sighting]
    cached: list[SourceResult] = Field(description="unexpired cached answers, no new queries")
    reports: list[ReportSummary] = Field(description="your reports that contain this IOC")


class ReportCreate(BaseModel):
    title: str = Field(max_length=300)
    text: str = Field(description="report text or IOC list (up to 1 MB); indicators are extracted")
    verdict: ReportVerdict = ReportVerdict.MALICIOUS
    source: str | None = Field(default=None, max_length=200, description="e.g. PT Fusion")
    url: str | None = Field(default=None, max_length=2000)
    published: date | None = None
    notes: str | None = Field(default=None, max_length=5000)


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
