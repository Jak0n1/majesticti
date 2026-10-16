"""ThreatFox (abuse.ch) — IOCs associated with malware (C2, payload delivery…).

API: POST https://threatfox-api.abuse.ch/api/v1/ (JSON), header Auth-Key.
`search_ioc` for network IOCs, `search_hash` for files (returns IOCs tied to the sample).
⚠ Based on documentation; verify with recorded responses.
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

    async def fetch(self, ioc: Ioc, client: httpx.AsyncClient) -> Any:
        body = (
            {"query": "search_hash", "hash": ioc.value}
            if ioc.type.is_hash
            else {"query": "search_ioc", "search_term": ioc.value}
        )
        response = await self._request(client, "POST", API, json=body, headers=self._headers())
        return response.json()

    @staticmethod
    def _matches(ioc: Ioc, entry: dict[str, Any]) -> bool:
        """search_ioc can return partial matches; keep exact ones (IPs are stored as ip:port)."""
        value = str(entry.get("ioc", "")).lower()
        if ioc.type is IocType.IPV4:
            return value == ioc.value or value.startswith(f"{ioc.value}:")
        return value == ioc.value.lower()

    def parse(self, ioc: Ioc, data: Any) -> SourceResult:
        status = data.get("query_status")
        if status in self.not_found_statuses:
            return self.result(ioc, SourceVerdict.NOT_FOUND, summary="Нет в базе ThreatFox")
        if status != "ok":
            return self.error(ioc, f"ThreatFox: {status}", "api_status")
        entries = data.get("data") or []
        if not ioc.type.is_hash:
            entries = [e for e in entries if self._matches(ioc, e)]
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
            # For a hash, ThreatFox returns the network IOCs (C2…) linked to the sample.
            related=[
                RelatedObject(
                    value=str(e["ioc"]),
                    kind=str(e.get("ioc_type") or "ioc"),
                    verdict=SourceVerdict.MALICIOUS,
                    note=e.get("threat_type"),
                )
                for e in entries[:MAX_RELATED]
                if ioc.type.is_hash and e.get("ioc")
            ],
            evidence_url=f"https://threatfox.abuse.ch/ioc/{first['id']}/"
            if first.get("id")
            else None,
        )
