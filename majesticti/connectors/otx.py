"""AlienVault OTX — community pulses (medium trust: anyone can publish a pulse).

API: GET https://otx.alienvault.com/api/v1/indicators/{section}/{value}/general,
header X-OTX-API-KEY. Unknown indicators come back with pulse_info.count = 0 (also for
URLs, which go percent-encoded into the path). Verified with recorded responses
(tests/fixtures/otx/). Pulse malware families are free text typed by pulse authors, so only
the most frequent ones become tags; the full list stays in details. ATT&CK techniques also come
from pulse authors: shown most frequent first, never part of the verdict.
"""

import re
from collections import Counter
from typing import Any
from urllib.parse import quote

import httpx

from majesticti.connectors.base import ApiConnector
from majesticti.core.models import (
    AttackTechnique,
    Ioc,
    IocType,
    SourceResult,
    SourceVerdict,
    Trust,
)

API = "https://otx.alienvault.com/api/v1/indicators"
MAX_PULSE_NAMES = 3
MAX_TAGS = 5
MAX_TECHNIQUES = 20
_TECHNIQUE_ID = re.compile(r"T\d{4}(\.\d{3})?")
_NOISE = frozenset({"", "unknown"})

_SECTIONS = {
    IocType.IPV4: "IPv4",
    IocType.IPV6: "IPv6",
    IocType.URL: "url",
    IocType.MD5: "file",
    IocType.SHA1: "file",
    IocType.SHA256: "file",
}
_WEB_SECTIONS = {"IPv4": "ip", "IPv6": "ip"}


def _techniques(pulses: list[dict[str, Any]]) -> list[AttackTechnique]:
    names: dict[str, str] = {}
    counts: Counter[str] = Counter()
    for pulse in pulses:
        for item in pulse.get("attack_ids") or []:
            if not isinstance(item, dict):
                continue
            tid = str(item.get("id") or "").strip().upper()
            if not _TECHNIQUE_ID.fullmatch(tid):
                continue
            counts[tid] += 1
            names.setdefault(tid, str(item.get("name") or "").strip()[:100])
    ordered = sorted(counts, key=lambda tid: (-counts[tid], tid))
    return [AttackTechnique(id=tid, name=names[tid]) for tid in ordered[:MAX_TECHNIQUES]]


def _section(ioc: Ioc) -> str:
    if ioc.type is IocType.DOMAIN:
        # OTX separates registrable domains from hostnames (subdomains).
        return "hostname" if ioc.value.count(".") >= 2 else "domain"
    return _SECTIONS[ioc.type]


class OtxConnector(ApiConnector):
    name = "otx"
    title = "AlienVault OTX"
    supported_types = frozenset(IocType)
    key_setting = "otx_key"
    trust = Trust.MEDIUM

    async def fetch(self, ioc: Ioc, client: httpx.AsyncClient) -> Any:
        value = quote(ioc.value, safe="") if ioc.type is IocType.URL else ioc.value
        try:
            response = await self._request(
                client,
                "GET",
                f"{API}/{_section(ioc)}/{value}/general",
                headers={"X-OTX-API-KEY": self._api_key or ""},
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise
        return response.json()

    def parse(self, ioc: Ioc, data: Any) -> SourceResult:
        section = _section(ioc)
        evidence = (
            f"https://otx.alienvault.com/indicator/{_WEB_SECTIONS.get(section, section)}/"
            f"{quote(ioc.value, safe='')}"
        )
        if not data:
            return self.result(ioc, SourceVerdict.NOT_FOUND, summary="Нет в OTX")
        pulse_info = data.get("pulse_info") or {}
        pulses = pulse_info.get("pulses") or []
        count = int(pulse_info.get("count") or len(pulses))
        validation = [v.get("message") or v.get("source") for v in data.get("validation") or []]
        family_counts = Counter(
            name
            for p in pulses
            for f in (p.get("malware_families") or [])
            if isinstance(f, dict)
            and (name := str(f.get("display_name") or f.get("id") or "").strip()).lower()
            not in _NOISE
        )
        families = [name for name, _ in family_counts.most_common()]
        adversaries = sorted(
            {
                a
                for p in pulses
                if (a := str(p.get("adversary") or "").strip()).lower() not in _NOISE
            }
        )
        details = {
            "pulse_count": count,
            "pulses": [p.get("name") for p in pulses[:10]],
            "malware_families": families,
            "adversaries": adversaries,
            "validation": validation,
        }
        if count:
            names = "; ".join(str(p.get("name")) for p in pulses[:MAX_PULSE_NAMES])
            return self.result(
                ioc,
                SourceVerdict.SUSPICIOUS,
                summary=f"Упоминается в {count} pulse(s): {names}",
                details=details,
                tags=families[:MAX_TAGS] + adversaries,
                techniques=_techniques(pulses),
                families=families,
                evidence_url=evidence,
            )
        if validation:
            return self.result(
                ioc,
                SourceVerdict.BENIGN,
                summary=f"В белом списке OTX: {validation[0]}",
                details=details,
                evidence_url=evidence,
            )
        return self.result(
            ioc,
            SourceVerdict.NOT_FOUND,
            summary="Нет pulses в OTX",
            details=details,
            evidence_url=evidence,
        )
