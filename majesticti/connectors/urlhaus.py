"""URLhaus (abuse.ch) — malware distribution URLs, hosts and payloads.

API: POST https://urlhaus-api.abuse.ch/v1/{url,host,payload}/ (form data), header Auth-Key.
Verified with recorded responses (tests/fixtures/urlhaus/).
"""

from typing import Any

import httpx

from majesticti.connectors._abusech import AbuseChConnector
from majesticti.core.models import Ioc, IocType, RelatedObject, SourceResult, SourceVerdict

API = "https://urlhaus-api.abuse.ch/v1"
MAX_RELATED = 10


class UrlhausConnector(AbuseChConnector):
    name = "urlhaus"
    title = "URLhaus (abuse.ch)"
    supported_types = frozenset(
        {IocType.URL, IocType.DOMAIN, IocType.IPV4, IocType.MD5, IocType.SHA256}
    )

    async def fetch(self, ioc: Ioc, client: httpx.AsyncClient) -> Any:
        if ioc.type is IocType.URL:
            endpoint, form = "url", {"url": ioc.value}
        elif ioc.type in (IocType.DOMAIN, IocType.IPV4):
            endpoint, form = "host", {"host": ioc.value}
        else:
            endpoint, form = "payload", {f"{ioc.type.value}_hash": ioc.value}
        response = await self._request(
            client, "POST", f"{API}/{endpoint}/", data=form, headers=self._headers()
        )
        return response.json()

    def parse(self, ioc: Ioc, data: Any) -> SourceResult:
        status = data.get("query_status")
        if status in self.not_found_statuses:
            return self.result(ioc, SourceVerdict.NOT_FOUND, summary="Нет в базе URLhaus")
        if status != "ok":
            return self.error(ioc, f"URLhaus: {status}", "api_status")
        if ioc.type is IocType.URL:
            return self._url(ioc, data)
        if ioc.type.is_hash:
            return self._payload(ioc, data)
        return self._host(ioc, data)

    def _url(self, ioc: Ioc, data: dict[str, Any]) -> SourceResult:
        payloads = data.get("payloads") or []
        return self.result(
            ioc,
            SourceVerdict.MALICIOUS,
            summary=(
                f"{data.get('threat') or 'malware'} · статус: {data.get('url_status') or '—'} · "
                f"добавлен {str(data.get('date_added') or '—')[:10]}"
            ),
            details={
                "url_status": data.get("url_status"),
                "threat": data.get("threat"),
                "date_added": data.get("date_added"),
                "blacklists": data.get("blacklists"),
                "payload_count": len(payloads),
            },
            tags=list(data.get("tags") or []),
            families=sorted({str(p["signature"]) for p in payloads if p.get("signature")}),
            related=[
                RelatedObject(
                    value=p["response_sha256"],
                    kind="file",
                    verdict=SourceVerdict.MALICIOUS,
                    note=p.get("signature") or p.get("file_type"),
                )
                for p in payloads[:MAX_RELATED]
                if p.get("response_sha256")
            ],
            evidence_url=data.get("urlhaus_reference"),
        )

    def _host(self, ioc: Ioc, data: dict[str, Any]) -> SourceResult:
        urls = data.get("urls") or []
        online = sum(1 for u in urls if u.get("url_status") == "online")
        # A host with only offline URLs is often a cleaned-up compromised site.
        verdict = SourceVerdict.MALICIOUS if online else SourceVerdict.SUSPICIOUS
        tags = sorted({t for u in urls for t in (u.get("tags") or [])})
        return self.result(
            ioc,
            verdict,
            summary=(
                f"Вредоносных URL на хосте: {data.get('url_count', len(urls))}, "
                f"активных: {online} · впервые {str(data.get('firstseen') or '—')[:10]}"
            ),
            details={
                "url_count": data.get("url_count", len(urls)),
                "online": online,
                "firstseen": data.get("firstseen"),
                "blacklists": data.get("blacklists"),
            },
            tags=tags,
            related=[
                RelatedObject(
                    value=u["url"],
                    kind="url",
                    verdict=SourceVerdict.MALICIOUS,
                    note=f"{u.get('threat') or ''} {u.get('url_status') or ''}".strip(),
                )
                for u in urls[:MAX_RELATED]
                if u.get("url")
            ],
            evidence_url=data.get("urlhaus_reference"),
        )

    def _payload(self, ioc: Ioc, data: dict[str, Any]) -> SourceResult:
        urls = data.get("urls") or []
        # file_type is often "unknown"; `magika` (content-based detection) is then more useful.
        file_type = data.get("file_type")
        if file_type in (None, "", "unknown"):
            file_type = data.get("magika") or file_type
        return self.result(
            ioc,
            SourceVerdict.MALICIOUS,
            summary=(
                f"{data.get('signature') or 'payload'} · {file_type or '—'} · "
                f"впервые {str(data.get('firstseen') or '—')[:10]}"
            ),
            details={
                "signature": data.get("signature"),
                "file_type": file_type,
                "file_size": data.get("file_size"),
                "firstseen": data.get("firstseen"),
                "lastseen": data.get("lastseen"),
                "url_count": data.get("url_count"),
                "sha256": data.get("sha256_hash"),
            },
            families=[str(data["signature"])] if data.get("signature") else [],
            related=[
                RelatedObject(value=u["url"], kind="url", verdict=SourceVerdict.MALICIOUS)
                for u in urls[:MAX_RELATED]
                if u.get("url")
            ],
            evidence_url=(
                f"https://urlhaus.abuse.ch/browse.php?search={data['sha256_hash']}"
                if data.get("sha256_hash")
                else None
            ),
        )
