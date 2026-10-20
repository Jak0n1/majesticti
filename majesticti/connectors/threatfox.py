"""ThreatFox (abuse.ch) — IOCs associated with malware (C2, payload delivery…).

API: POST https://threatfox-api.abuse.ch/api/v1/ (JSON), header Auth-Key.
`search_ioc` finds the IOC itself (hashes included: ThreatFox lists payload hashes as IOCs);
`search_hash` returns the network IOCs (C2…) tied to a sample. A hash needs both queries.
Verified with recorded responses (tests/fixtures/threatfox/).
"""

from typing import Any

import httpx

from majesticti.connectors._abusech import AbuseChConnector
from majesticti.core.models import Ioc, IocType, RelatedObject, SourceResult, SourceVerdict

API = "https://threatfox-api.abuse.ch/api/v1/"
HIGH_CONFIDENCE = 75  # confidence_level at/above which an entry counts as malicious
MAX_RELATED = 10


class ThreatFoxConnector(AbuseChConnector):
    name = "threatfox"
    title = "ThreatFox (abuse.ch)"
    supported_types = frozenset(
        {IocType.IPV4, IocType.DOMAIN, IocType.URL, IocType.MD5, IocType.SHA256}
    )

    async def _query(self, client: httpx.AsyncClient, body: dict[str, str]) -> Any:
        response = await self._request(client, "POST", API, json=body, headers=self._headers())
        return response.json()

    async def fetch(self, ioc: Ioc, client: httpx.AsyncClient) -> Any:
        own = await self._query(client, {"query": "search_ioc", "search_term": ioc.value})
        if not ioc.type.is_hash:
            return own
        linked = await self._query(client, {"query": "search_hash", "hash": ioc.value})
        return {"search_ioc": own, "search_hash": linked}

    @staticmethod
    def _matches(ioc: Ioc, entry: dict[str, Any]) -> bool:
        """search_ioc can return partial matches; keep exact ones (IPs are stored as ip:port)."""
        value = str(entry.get("ioc", "")).lower()
        if ioc.type is IocType.IPV4:
            return value == ioc.value or value.startswith(f"{ioc.value}:")
        return value == ioc.value.lower()

    @staticmethod
    def _entries(response: Any) -> list[dict[str, Any]]:
        # On no_result, `data` is a message string, not a list.
        return list(response.get("data") or []) if response.get("query_status") == "ok" else []

    def parse(self, ioc: Ioc, data: Any) -> SourceResult:
        responses: list[Any] = (
            [data["search_ioc"], data["search_hash"]] if ioc.type.is_hash else [data]
        )
        for response in responses:
            status = response.get("query_status")
            if status != "ok" and status not in self.not_found_statuses:
                return self.error(ioc, f"ThreatFox: {status}", "api_status")
        own = [e for e in self._entries(responses[0]) if self._matches(ioc, e)]
        linked = self._entries(responses[1]) if ioc.type.is_hash else []
        # The sample itself decides the verdict; failing that, C2s tied to it prove it malicious.
        entries = own or linked
        if not entries:
            return self.result(ioc, SourceVerdict.NOT_FOUND, summary="Нет в базе ThreatFox")

        confidence = max(int(e.get("confidence_level") or 0) for e in entries)
        verdict = (
            SourceVerdict.MALICIOUS if confidence >= HIGH_CONFIDENCE else SourceVerdict.SUSPICIOUS
        )
        malware = sorted({str(e.get("malware_printable") or e.get("malware")) for e in entries})
        threat_types = sorted({str(e.get("threat_type")) for e in entries if e.get("threat_type")})
        first = entries[0]
        return self.result(
            ioc,
            verdict,
            summary=(
                f"{', '.join(malware)} · {', '.join(threat_types) or '—'} · "
                f"уверенность {confidence}%"
            ),
            details={
                "malware": malware,
                "threat_types": threat_types,
                "confidence": confidence,
                "first_seen": min(str(e.get("first_seen") or "") for e in entries) or None,
                "entries": len(entries),
            },
            tags=sorted({t for e in entries for t in (e.get("tags") or [])}),
            # "Agent Tesla" and Malpedia's "win.agent_tesla": either may match ATT&CK.
            families=sorted(
                {
                    str(n)
                    for e in entries
                    for n in (e.get("malware_printable"), e.get("malware"))
                    if n
                }
            ),
            # For a hash, the network IOCs (C2…) linked to the sample.
            related=[
                RelatedObject(
                    value=str(e["ioc"]),
                    kind=str(e.get("ioc_type") or "ioc"),
                    verdict=SourceVerdict.MALICIOUS,
                    note=e.get("threat_type"),
                )
                for e in linked[:MAX_RELATED]
                if e.get("ioc")
            ],
            evidence_url=f"https://threatfox.abuse.ch/ioc/{first['id']}/"
            if first.get("id")
            else None,
        )
