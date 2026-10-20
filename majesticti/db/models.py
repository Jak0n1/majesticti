"""Database schema (TZ §6.4).

The raw text a user pasted is never stored — only extracted IOCs and a hash of the input.
Private checks (TZ F-HS-2) write nothing at all.
"""

from datetime import UTC, date, datetime
from typing import Any, ClassVar

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    Dialect,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class UTCDateTime(TypeDecorator[datetime]):
    """Timezone-aware UTC datetimes on every backend (SQLite drops tzinfo)."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        return value.replace(tzinfo=UTC) if value is not None else None


class Base(DeclarativeBase):
    type_annotation_map: ClassVar[dict[Any, Any]] = {
        datetime: UTCDateTime,
        dict[str, Any]: JSON,
        list[Any]: JSON,
    }


class User(Base):
    """A team member (TZ F-AD-3). Never deleted, only disabled: history keeps the author."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime]
    last_login_at: Mapped[datetime | None]


class UserSession(Base):
    """Browser session. Only a SHA-256 of the cookie value is stored."""

    __tablename__ = "sessions"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime]
    expires_at: Mapped[datetime] = mapped_column(index=True)


class ApiToken(Base):
    """Personal token for scripts (Authorization: Bearer …). Only a SHA-256 is stored."""

    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime]
    last_used_at: Mapped[datetime | None]
    expires_at: Mapped[datetime | None]  # None: no end date of its own (MTI_API_TOKEN_DAYS)


class Check(Base):
    __tablename__ = "checks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(index=True)
    case_tag: Mapped[str | None] = mapped_column(String(100), index=True)
    input_hash: Mapped[str] = mapped_column(String(64))
    ioc_count: Mapped[int] = mapped_column(Integer)
    # Who ran it; NULL for checks made before accounts existed or with auth disabled.
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    user: Mapped[User | None] = relationship(lazy="joined")

    iocs: Mapped[list["CheckIoc"]] = relationship(
        back_populates="check", cascade="all, delete-orphan", order_by="CheckIoc.position"
    )
    results: Mapped[list["SourceResultRow"]] = relationship(
        back_populates="check", cascade="all, delete-orphan", order_by="SourceResultRow.id"
    )


class IocRow(Base):
    __tablename__ = "iocs"
    __table_args__ = (UniqueConstraint("type", "value", name="uq_iocs_type_value"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    type: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(Text)
    first_seen_at: Mapped[datetime]
    last_seen_at: Mapped[datetime]


class CheckIoc(Base):
    __tablename__ = "check_iocs"

    check_id: Mapped[str] = mapped_column(
        ForeignKey("checks.id", ondelete="CASCADE"), primary_key=True
    )
    ioc_id: Mapped[int] = mapped_column(ForeignKey("iocs.id"), primary_key=True, index=True)
    position: Mapped[int] = mapped_column(Integer)
    aggregate_verdict: Mapped[str | None] = mapped_column(String(16))
    conflict: Mapped[bool] = mapped_column(Boolean, default=False)

    check: Mapped[Check] = relationship(back_populates="iocs")
    ioc: Mapped[IocRow] = relationship(lazy="joined")


class SourceResultRow(Base):
    __tablename__ = "source_results"

    id: Mapped[int] = mapped_column(primary_key=True)
    check_id: Mapped[str] = mapped_column(ForeignKey("checks.id", ondelete="CASCADE"), index=True)
    ioc_id: Mapped[int] = mapped_column(ForeignKey("iocs.id"), index=True)
    source: Mapped[str] = mapped_column(String(50))
    verdict: Mapped[str] = mapped_column(String(20))
    # Full normalized SourceResult (without `raw`), so history renders exactly like live.
    payload: Mapped[dict[str, Any]]

    check: Mapped[Check] = relationship(back_populates="results")


class CacheEntry(Base):
    __tablename__ = "cache_entries"

    source: Mapped[str] = mapped_column(String(50), primary_key=True)
    ioc_type: Mapped[str] = mapped_column(String(16), primary_key=True)
    ioc_value: Mapped[str] = mapped_column(Text, primary_key=True)
    payload: Mapped[dict[str, Any]]
    expires_at: Mapped[datetime] = mapped_column(index=True)


class Report(Base):
    """A threat-hunting report whose indicators form the team's own IOC base."""

    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(300))
    source: Mapped[str | None] = mapped_column(String(200))  # "PT Fusion", a vendor, a team
    url: Mapped[str | None] = mapped_column(String(2000))
    published: Mapped[date | None] = mapped_column(Date)
    verdict: Mapped[str] = mapped_column(String(16))  # malicious | suspicious
    notes: Mapped[str | None] = mapped_column(Text)
    ioc_count: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(index=True)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    user: Mapped[User | None] = relationship(lazy="joined")


class ReportIoc(Base):
    __tablename__ = "report_iocs"
    __table_args__ = (
        UniqueConstraint("report_id", "type", "value", name="uq_report_iocs"),
        Index("ix_report_iocs_type_value", "type", "value"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    report_id: Mapped[int] = mapped_column(ForeignKey("reports.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(Text)


class QuotaUsage(Base):
    __tablename__ = "quota_usage"

    source: Mapped[str] = mapped_column(String(50), primary_key=True)
    day: Mapped[date] = mapped_column(Date, primary_key=True)
    used: Mapped[int] = mapped_column(Integer, default=0)


# --- Reference data (majesticti/reference.py): replaced as a whole by newer feed versions ---------


class KevEntry(Base):
    """CISA Known Exploited Vulnerabilities: CVEs exploited in the wild."""

    __tablename__ = "cve_kev"

    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    date_added: Mapped[date | None] = mapped_column(Date)
    ransomware: Mapped[bool] = mapped_column(Boolean, default=False)
    name: Mapped[str | None] = mapped_column(Text)


class EpssScore(Base):
    """FIRST EPSS: probability that a CVE is exploited in the next 30 days."""

    __tablename__ = "cve_epss"

    cve: Mapped[str] = mapped_column(String(32), primary_key=True)
    epss: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)


class AttackEntry(Base):
    """MITRE ATT&CK, compact: `tactic:…`, `technique:T…`, `software:S…` and `name:<family key>`."""

    __tablename__ = "attack_entries"

    key: Mapped[str] = mapped_column(String(160), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))  # tactic | technique | software | name
    name: Mapped[str | None] = mapped_column(Text)
    data: Mapped[dict[str, Any]]


class ReferenceFeed(Base):
    __tablename__ = "reference_feeds"

    name: Mapped[str] = mapped_column(String(16), primary_key=True)  # kev | epss | attack
    version: Mapped[str] = mapped_column(String(40))  # the feed's own ISO date: ordered as text
    rows: Mapped[int] = mapped_column(Integer)
    origin: Mapped[str] = mapped_column(String(200))  # "скачан", "файл …"
    loaded_at: Mapped[datetime]
    checked_at: Mapped[datetime]  # last successful download attempt, newer or not
