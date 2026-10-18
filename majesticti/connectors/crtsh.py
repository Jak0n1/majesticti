"""crt.sh — Certificate Transparency search (TZ §5.7.1). No key; informational only.

No official API: the web UI's JSON output is used. The service is slow and sometimes
returns an empty body or 502/503, hence the explicit empty check. Outages are absorbed by
the orchestrator's circuit breaker, so the timeout stays moderate (big answers take ~5 s).
"""

import re
from datetime import timedelta
from typing import Any

import httpx

from majesticti.connectors.base import ApiConnector, SourceUnavailableError, short_date
from majesticti.connectors.base import parse_datetime as parse_dt
from majesticti.core.models import Ioc, IocType, SourceResult, SourceVerdict, Trust

URL = "https://crt.sh/"
NEW_DOMAIN_DAYS = 30  # tag `new-domain` (TZ §5.7.1), shared with RDAP
RECENT_DAYS = 30
MAX_SUBDOMAINS = 200
_ORG_RE = re.compile(r"(?:^|,\s*)O=([^,]+)")


class CrtShConnector(ApiConnector):
    name = "crtsh"
    title = "crt.sh (Certificate Transparency)"
    supported_types = frozenset({IocType.DOMAIN})
    trust = Trust.LOW
    timeout = 15.0
    cache_ttl = timedelta(days=7)
    max_concurrency = 2

    async def fetch(self, ioc: Ioc, client: httpx.AsyncClient) -> Any:
        response = await self._request(
            client,
            "GET",
            URL,
            params={"q": ioc.value, "output": "json"},
            timeout=self.timeout,
            follow_redirects=True,  # no key to leak
        )
        if not response.content.strip():
            raise SourceUnavailableError("crt.sh вернул пустой ответ")
        return response.json()

    def parse(self, ioc: Ioc, data: Any) -> SourceResult:
        entries: list[dict[str, Any]] = data or []
        if not entries:
            return self.result(ioc, SourceVerdict.NOT_FOUND, summary="Сертификаты не найдены")

        now = self.now()
        issued = [d for e in entries if (d := parse_dt(e.get("not_before")))]
        first = min(issued) if issued else None
        names = {
            n.strip().lower().removeprefix("*.")
            for e in entries
            for n in str(e.get("name_value", "")).split("\n")
            if n.strip()
        }
        subdomains = sorted(n for n in names if n.endswith(f".{ioc.value}"))
        issuers = sorted(
            {m.group(1).strip() for e in entries if (m := _ORG_RE.search(e.get("issuer_name", "")))}
        )
        recent = sum(1 for d in issued if now - d <= timedelta(days=RECENT_DAYS))

        tags = []
        if first and now - first <= timedelta(days=NEW_DOMAIN_DAYS):
            tags.append("new-domain")
        return self.result(
            ioc,
            SourceVerdict.UNRATED,
            summary=(
                f"{len(entries)} сертификатов, первый выпущен {short_date(first)}, "
                f"поддоменов: {len(subdomains)}"
            ),
            details={
                "certificates": len(entries),
                "first_issued": first.isoformat() if first else None,
                "issued_last_30_days": recent,
                "issuers": issuers,
                "subdomains": subdomains[:MAX_SUBDOMAINS],
                "subdomains_total": len(subdomains),
            },
            tags=tags,
            evidence_url=f"https://crt.sh/?q={ioc.value}",
        )
