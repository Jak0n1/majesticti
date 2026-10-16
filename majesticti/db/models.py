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
    ForeignKey,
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


class Check(Base):
    __tablename__ = "checks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(index=True)
    case_tag: Mapped[str | None] = mapped_column(String(100), index=True)
    input_hash: Mapped[str] = mapped_column(String(64))
    ioc_count: Mapped[int] = mapped_column(Integer)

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


class QuotaUsage(Base):
    __tablename__ = "quota_usage"

    source: Mapped[str] = mapped_column(String(50), primary_key=True)
    day: Mapped[date] = mapped_column(Date, primary_key=True)
    used: Mapped[int] = mapped_column(Integer, default=0)
