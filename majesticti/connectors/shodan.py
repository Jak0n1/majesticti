"""Shodan InternetDB — open ports, software, known CVEs and tags of an IP. Free, no key.

API: GET https://internetdb.shodan.io/{ip} → {ip, ports, cpes, hostnames, tags, vulns};
HTTP 404 means "no information". Data is refreshed about weekly. IPv4 only.
Context, not reputation: tags such as "c2" are set automatically by Shodan's scanners, so
they become a suspicious signal (informational trust), never a malicious verdict.
"""

import re
from typing import Any

import httpx

from majesticti.connectors.base import ApiConnector
from majesticti.core.models import Ioc, IocType, RelatedObject, SourceResult, SourceVerdict, Trust

API = "https://internetdb.shodan.io"
# Tags that point at malicious activity on the host itself.
SUSPICIOUS_TAGS = frozenset({"c2", "malware", "compromised", "doublepulsar"})
MAX_PORTS = 12
MAX_SOFTWARE = 4
MAX_RELATED = 10
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def _software(cpe: str) -> str:
    """cpe:/a:f5:nginx:1.25.5 → nginx 1.25.5; cpe:/o:canonical:ubuntu_linux → ubuntu linux."""
    parts = cpe.split(":")
    if len(parts) < 4:
        return cpe
    name = parts[3].replace("_", " ")
    return f"{name} {parts[4]}" if len(parts) > 4 and parts[4] else name


class ShodanConnector(ApiConnector):
    name = "shodan"
    title = "Shodan InternetDB"
    supported_types = frozenset({IocType.IPV4})
    trust = Trust.LOW

    async def fetch(self, ioc: Ioc, client: httpx.AsyncClient) -> Any:
        try:
            response = await self._request(client, "GET", f"{API}/{ioc.value}")
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise
        return response.json()

    def parse(self, ioc: Ioc, data: Any) -> SourceResult:
        if not data:
            return self.result(ioc, SourceVerdict.NOT_FOUND, summary="Нет данных в Shodan")
        ports = sorted(int(p) for p in data.get("ports") or [])
        software = list(dict.fromkeys(_software(str(c)) for c in data.get("cpes") or []))
        vulns = sorted({c for v in data.get("vulns") or [] if _CVE.fullmatch(c := str(v).upper())})
        tags = [str(t) for t in data.get("tags") or []]
        hostnames = [str(h) for h in data.get("hostnames") or []]

        parts = []
        if ports:
            shown = ", ".join(map(str, ports[:MAX_PORTS]))
            parts.append(f"порты {shown}" + (" …" if len(ports) > MAX_PORTS else ""))
        if software:
            parts.append(", ".join(software[:MAX_SOFTWARE]))
        if vulns:
            parts.append(f"CVE: {len(vulns)}")
        flagged = sorted(SUSPICIOUS_TAGS.intersection(tags))
        if flagged:
            parts.insert(0, "Shodan отмечает: " + ", ".join(flagged))
        return self.result(
            ioc,
            SourceVerdict.SUSPICIOUS if flagged else SourceVerdict.UNRATED,
            summary=" · ".join(parts) or "Хост известен Shodan, открытых портов нет",
            details={
                "ports": ports,
                "software": software,
                "hostnames": hostnames,
            },
            tags=tags,
            related=[
                RelatedObject(value=h, kind="hostname", verdict=SourceVerdict.UNRATED)
                for h in hostnames[:MAX_RELATED]
            ],
            cves=vulns,
            evidence_url=f"https://www.shodan.io/host/{ioc.value}",
        )
