"""Core domain models shared by extraction, connectors, orchestration and the API."""

from datetime import date, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class IocType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"

    @property
    def is_hash(self) -> bool:
        return self in {IocType.MD5, IocType.SHA1, IocType.SHA256}

    @property
    def is_ip(self) -> bool:
        return self in {IocType.IPV4, IocType.IPV6}


class Ioc(BaseModel):
    """A normalized indicator. `value` is canonical: lowercase, refanged, punycode hosts."""

    model_config = ConfigDict(frozen=True)

    value: str
    type: IocType


class SkipReason(StrEnum):
    NON_PUBLIC_IP = "non_public_ip"  # RFC 1918, loopback, link-local, CGNAT, documentation...
    NON_PUBLIC_DOMAIN = "non_public_domain"  # example.com, *.local, *.corp, single-label hosts...
    FILE_EXTENSION_TLD = "file_extension_tld"  # report.zip, setup.py — TLD looks like a file
    LIMIT = "limit"  # beyond MTI_MAX_IOCS_PER_CHECK


class SkippedIoc(BaseModel):
    """An indicator that was recognized but will not be looked up (TZ F-IN-5, F-IN-9)."""

    model_config = ConfigDict(frozen=True)

    value: str
    type: IocType
    reason: SkipReason


class SourceVerdict(StrEnum):
    """Verdict of a single source (TZ F-VD-1)."""

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    UNRATED = "unrated"  # the source knows the object but has no category for it
    NOT_FOUND = "not_found"
    ERROR = "error"
    QUOTA_EXCEEDED = "quota_exceeded"
    UNSUPPORTED = "unsupported"


class Trust(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class RelatedObject(BaseModel):
    """An object linked to the checked IOC by a source (TZ F-VD-10).

    Shown separately; never affects the aggregate verdict of the checked IOC.
    """

    value: str
    kind: str  # "ip", "domain", "url", "file", ... — free-form, source-specific
    verdict: SourceVerdict
    note: str | None = None


class SandboxReport(BaseModel):
    """A sandbox or scanner verdict on a file, relayed by a source (MalwareBazaar's vendor_intel).

    Shown in the source card; never affects the aggregate verdict (as related objects, F-VD-10).
    """

    service: str
    verdict: SourceVerdict  # malicious / suspicious / benign / unrated
    label: str | None = None  # the service's own words: "Malicious activity", "10/10"
    family: str | None = None
    url: str | None = None


class AttackTechnique(BaseModel):
    """A MITRE ATT&CK technique a source associates with the IOC (OTX pulse authors)."""

    id: str  # T1056, T1059.001
    name: str


class SourceResult(BaseModel):
    """Normalized answer of one source for one IOC (TZ §6.3)."""

    source: str
    ioc: Ioc
    verdict: SourceVerdict
    trust: Trust = Trust.MEDIUM
    summary: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    related: list[RelatedObject] = Field(default_factory=list)
    sandboxes: list[SandboxReport] = Field(default_factory=list)
    techniques: list[AttackTechnique] = Field(default_factory=list)
    cves: list[str] = Field(default_factory=list)  # CVE-2024-3400
    # Malware families as the source names them ("AgentTesla", "win.agent_tesla"): matched
    # against MITRE ATT&CK software (majesticti/attack.py).
    families: list[str] = Field(default_factory=list)
    evidence_url: str | None = None
    fetched_at: datetime
    from_cache: bool = False
    latency_ms: int = 0
    raw: dict[str, Any] | None = None


class AggregateVerdict(StrEnum):
    """The three-state aggregate verdict (TZ F-VD-2)."""

    MALICIOUS = "malicious"
    UNKNOWN = "unknown"
    BENIGN = "benign"


class AggregateResult(BaseModel):
    ioc: Ioc
    verdict: AggregateVerdict
    conflict: bool = False  # sources disagree: malicious vs benign (TZ F-VD-5)
    allowlisted: bool = False
    malicious_sources: list[str] = Field(default_factory=list)
    # Sources with suspicious signals, incl. "malicious" from non-high-trust sources (TZ F-VD-9)
    suspicious_sources: list[str] = Field(default_factory=list)


class CveInfo(BaseModel):
    """What reference data says about a CVE (CISA KEV, FIRST EPSS). Context, never a verdict."""

    cve: str
    kev: bool = False  # exploited in the wild (CISA Known Exploited Vulnerabilities)
    kev_added: date | None = None
    kev_ransomware: bool = False  # known to be used in ransomware campaigns
    kev_name: str | None = None
    epss: float | None = None  # probability of exploitation in the next 30 days, 0..1
    epss_percentile: float | None = None


class AttackTactic(BaseModel):
    id: str  # TA0006
    shortname: str  # credential-access
    name: str


class AttackTechniqueInfo(BaseModel):
    id: str  # T1059.001
    name: str
    tactics: list[str]  # tactic shortnames


class AttackFamily(BaseModel):
    """What ATT&CK attributes to a malware family or tool: its profile, not this sample's doing."""

    id: str  # S0331
    name: str
    aliases: list[str] = Field(default_factory=list)
    techniques: list[str] = Field(default_factory=list)


class AttackInfo(BaseModel):
    """MITRE ATT&CK for the families and techniques of a check. Context, never a verdict."""

    version: str  # "2026-10-13 v20.0"
    tactics: list[AttackTactic]  # matrix order
    families: dict[str, AttackFamily] = Field(
        default_factory=dict, description="family name as a source wrote it → ATT&CK software"
    )
    techniques: dict[str, AttackTechniqueInfo] = Field(default_factory=dict)
