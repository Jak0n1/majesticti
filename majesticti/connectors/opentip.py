"""Kaspersky OpenTIP (TZ §5.6). Free token with a daily request limit.

API: GET https://opentip.kaspersky.com/api/v1/search/{hash|ip|domain|url}?request=…,
header x-api-key. Every object gets a zone (Red/Orange/Yellow/Grey/Green); related
objects carry their own zones and never affect the checked IOC's verdict (TZ F-VD-10).
Verified with recorded responses (tests/fixtures/opentip/): an unknown object is HTTP 404,
the body is JSON served as text/plain, the free tier returns no related-object lists.
Green is a source-level "clean"; it only feeds conflict detection (see core/verdict.py).
Domain and URL answers carry the domain's registration record — the only registration data for
.ru/.su/.рф, which have no RDAP.
"""

import logging
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import httpx

from majesticti.connectors.base import ApiConnector, parse_datetime, short_date
from majesticti.connectors.rdap import domain_tags
from majesticti.core.models import Ioc, IocType, RelatedObject, SourceResult, SourceVerdict, Trust

logger = logging.getLogger(__name__)

API = "https://opentip.kaspersky.com/api/v1/search"
MAX_RELATED = 20
MAX_DETECTIONS = 3
# Statuses that say nothing beyond the zone itself (IpGeneralInfo.Status is "known").
_TRIVIAL_STATUSES = frozenset({"known", "unknown"})

ZONES: dict[str, tuple[SourceVerdict, str, str | None]] = {
    # zone: (verdict, Russian name, tag)
    "red": (SourceVerdict.MALICIOUS, "Красная", None),
    "orange": (SourceVerdict.SUSPICIOUS, "Оранжевая", "untrusted"),
    "yellow": (SourceVerdict.SUSPICIOUS, "Жёлтая", "adware/riskware"),
    "grey": (SourceVerdict.UNRATED, "Серая", None),
    "gray": (SourceVerdict.UNRATED, "Серая", None),
    "green": (SourceVerdict.BENIGN, "Зелёная", None),  # seen even on fresh ClearFake domains
}
_SEARCH_KIND = {
    IocType.MD5: "hash",
    IocType.SHA1: "hash",
    IocType.SHA256: "hash",
    IocType.IPV4: "ip",
    IocType.DOMAIN: "domain",
    IocType.URL: "url",
}
_ID_KEYS = ("Ip", "Domain", "Url", "Host", "Sha256", "Md5", "Sha1")
_WHOIS_KEYS = ("DomainWhoIsInfo", "UrlDomainWhoIs")
# Registration dates are Moscow midnights sent as UTC (1998-12-24T21:00:00Z is 25 December).
_MSK = timezone(timedelta(hours=3))


def _zone(value: object) -> tuple[SourceVerdict, str, str | None] | None:
    return ZONES.get(str(value).strip().lower()) if value else None


def _msk_date(value: object) -> datetime | None:
    parsed = parse_datetime(value)
    return parsed.astimezone(_MSK) if parsed else None


def _field(obj: object, key: str) -> str | None:
    """`obj[key]` as a non-empty string; None when the shape is not what OpenTIP documents."""
    value = obj.get(key) if isinstance(obj, dict) else None
    return value if isinstance(value, str) and value else None


def _strings(value: object) -> list[str]:
    """A list of strings; a lone string is one item, any other shape is dropped."""
    items = [value] if isinstance(value, str) else value if isinstance(value, list) else []
    return [v for v in items if isinstance(v, str) and v]


def _category(value: object) -> str:
    """CATEGORY_INFORMATION_TECHNOLOGIES → information technologies."""
    return str(value).removeprefix("CATEGORY_").replace("_", " ").lower()


class OpenTipConnector(ApiConnector):
    name = "opentip"
    title = "Kaspersky OpenTIP"
    supported_types = frozenset(_SEARCH_KIND)
    key_setting = "opentip_key"
    daily_limit_setting = "opentip_daily_limit"
    trust = Trust.HIGH
    max_concurrency = 2  # be gentle with the daily quota

    def cache_ttl_for(self, ioc: Ioc) -> timedelta:
        return timedelta(hours=72) if ioc.type.is_hash else timedelta(hours=24)

    async def fetch(self, ioc: Ioc, client: httpx.AsyncClient) -> Any:
        try:
            response = await self._request(
                client,
                "GET",
                f"{API}/{_SEARCH_KIND[ioc.type]}",
                params={"request": ioc.value},
                headers={"x-api-key": self._api_key or ""},
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise
        return response.json()

    def parse(self, ioc: Ioc, data: Any) -> SourceResult:
        if not data:
            return self.result(ioc, SourceVerdict.NOT_FOUND, summary="Нет данных в OpenTIP")

        raw_zone = data.get("Zone")
        zone = _zone(raw_zone)
        if zone is None:
            logger.warning("opentip: unknown zone value %r", raw_zone)
            verdict, zone_name, tag = SourceVerdict.UNRATED, str(raw_zone or "—"), None
        else:
            verdict, zone_name, tag = zone

        general = next(
            (v for k, v in data.items() if k.endswith("GeneralInfo") and isinstance(v, dict)), {}
        )
        status = general.get("FileStatus") or general.get("Status")
        categories = [
            _category(c.get("Name", c) if isinstance(c, dict) else c)
            for c in general.get("Categories") or []
        ]
        detections = list(
            dict.fromkeys(
                str(d["DetectionName"])
                for d in data.get("DetectionsInfo") or []
                if isinstance(d, dict) and d.get("DetectionName")
            )
        )
        summary = f"{zone_name} зона"
        if status and str(status).lower() not in _TRIVIAL_STATUSES:
            summary += f": {status}"
        if detections:
            more = len(detections) - MAX_DETECTIONS
            summary += " · " + ", ".join(detections[:MAX_DETECTIONS])
            summary += f" и ещё {more}" if more > 0 else ""
        if categories:
            summary += " · " + ", ".join(categories)
        whois = next((v for k in _WHOIS_KEYS if isinstance(v := data.get(k), dict)), {})
        created, expires = _msk_date(whois.get("Created")), _msk_date(whois.get("Expires"))
        registrar = _field(whois.get("Registrar"), "Info")
        if created or registrar:
            summary += f" · зарегистрирован {short_date(created)} · регистратор {registrar or '—'}"
        return self.result(
            ioc,
            verdict,
            summary=summary,
            details={
                "zone": raw_zone,
                "status": status,
                "categories": categories,
                "detections": detections,
                "registered": short_date(created) if created else None,
                "expires": short_date(expires) if expires else None,
                "registrar": registrar,
                "nameservers": [ns.lower() for ns in _strings(whois.get("NameServers"))],
                "domain_status": _strings(whois.get("DomainStatus")),
                "general": general,
            },
            tags=([tag] if tag else []) + domain_tags(self.now(), created, expires),
            related=self._related(data),
            evidence_url=f"https://opentip.kaspersky.com/{quote(ioc.value, safe='')}/",
        )

    @staticmethod
    def _related(data: dict[str, Any]) -> list[RelatedObject]:
        """Every list of objects that carry their own `Zone` (DNS resolutions, URLs, files…)."""
        related: list[RelatedObject] = []
        for key, items in data.items():
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict) or "Zone" not in item:
                    continue
                value = next((item[k] for k in _ID_KEYS if item.get(k)), None)
                zone = _zone(item.get("Zone"))
                if value is None:
                    continue
                related.append(
                    RelatedObject(
                        value=str(value),
                        kind=key,
                        verdict=zone[0] if zone else SourceVerdict.UNRATED,
                        note=f"{zone[1] if zone else item.get('Zone')} зона",
                    )
                )
                if len(related) >= MAX_RELATED:
                    return related
        return related
