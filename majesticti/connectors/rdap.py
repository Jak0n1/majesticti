"""RDAP with WHOIS fallback (TZ §5.7.2). No key; informational only.

Servers come from the IANA bootstrap files (RFC 9224), refreshed daily. TLDs without RDAP —
notably .ru, .su and .рф (checked 2026-10-16) — fall back to WHOIS over TCP/43.
"""

import asyncio
import ipaddress
import re
from datetime import datetime, timedelta
from typing import Any

import httpx

from majesticti.connectors.base import _LIMITER, ApiConnector, short_date
from majesticti.connectors.base import parse_datetime as parse_dt
from majesticti.connectors.crtsh import NEW_DOMAIN_DAYS
from majesticti.core.cache import utcnow
from majesticti.core.models import Ioc, IocType, SourceResult, SourceVerdict, Trust

BOOTSTRAP = {
    "dns": "https://data.iana.org/rdap/dns.json",
    "ipv4": "https://data.iana.org/rdap/ipv4.json",
    "ipv6": "https://data.iana.org/rdap/ipv6.json",
}
BOOTSTRAP_TTL = timedelta(days=1)
# TLDs without RDAP whose WHOIS server we know; others are resolved via whois.iana.org.
WHOIS_SERVERS = {"ru": "whois.tcinet.ru", "su": "whois.tcinet.ru", "xn--p1ai": "whois.tcinet.ru"}
WHOIS_IANA = "whois.iana.org"
WHOIS_TIMEOUT = 10.0
EXPIRING_DAYS = 14
_WHOIS_NOT_FOUND = re.compile(r"no entries found|no match|not found|no data found", re.I)
_WHOIS_LINE = re.compile(r"^\s*([A-Za-z][\w /-]*?)\s*:\s*(.*?)\s*$")
# The referral comes over plain TCP: only a host name is followed — no IP literals, ports or
# junk — so a tampered answer cannot aim the connection at an arbitrary internal address.
_WHOIS_HOST = re.compile(r"(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")

type Payload = dict[str, Any]


async def whois_query(server: str, query: str, limit_s: float = WHOIS_TIMEOUT) -> str:
    async with asyncio.timeout(limit_s):
        reader, writer = await asyncio.open_connection(server, 43)
        try:
            writer.write(f"{query}\r\n".encode())
            await writer.drain()
            data = await reader.read(256 * 1024)
        finally:
            writer.close()
    return data.decode("utf-8", errors="replace")


def parse_whois(text: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        if line.startswith(("%", "#")):
            continue
        if m := _WHOIS_LINE.match(line):
            key, value = m.group(1).lower(), m.group(2)
            if value:
                fields.setdefault(key, []).append(value)
    return fields


def _vcard(entity: Payload, prop: str) -> str | None:
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] == prop and isinstance(item[3], str) and item[3]:
            return item[3]
    return None


def _entity(data: Payload, role: str) -> Payload | None:
    return next((e for e in data.get("entities") or [] if role in (e.get("roles") or [])), None)


def _events(data: Payload) -> dict[str, datetime | None]:
    return {
        e.get("eventAction", ""): parse_dt(e.get("eventDate")) for e in data.get("events") or []
    }


class RdapConnector(ApiConnector):
    name = "rdap"
    title = "RDAP / WHOIS"
    supported_types = frozenset({IocType.DOMAIN, IocType.IPV4, IocType.IPV6})
    trust = Trust.LOW
    cache_ttl = timedelta(days=7)
    min_interval = 1.0  # registries rate-limit aggressively
    max_concurrency = 2

    _bootstrap: dict[str, tuple[datetime, list[Any]]] = {}  # noqa: RUF012 — shared cache
    _whois_referrals: dict[str, str | None] = {}  # noqa: RUF012

    # --- Server discovery ------------------------------------------------------------

    async def _services(self, kind: str, client: httpx.AsyncClient) -> list[Any]:
        cached = self._bootstrap.get(kind)
        if cached and utcnow() - cached[0] < BOOTSTRAP_TTL:
            return cached[1]
        response = await self._request(client, "GET", BOOTSTRAP[kind], follow_redirects=True)
        services: list[Any] = response.json().get("services", [])
        self._bootstrap[kind] = (utcnow(), services)
        return services

    async def _domain_server(self, tld: str, client: httpx.AsyncClient) -> str | None:
        for tlds, urls in await self._services("dns", client):
            if tld in tlds and urls:
                return str(urls[0])
        return None

    async def _ip_server(self, ip: str, client: httpx.AsyncClient) -> str | None:
        addr = ipaddress.ip_address(ip)
        kind = "ipv4" if addr.version == 4 else "ipv6"
        for prefixes, urls in await self._services(kind, client):
            if urls and any(addr in ipaddress.ip_network(p) for p in prefixes):
                return str(urls[0])
        return None

    async def _whois_server(self, tld: str) -> str | None:
        if tld in WHOIS_SERVERS:
            return WHOIS_SERVERS[tld]
        if tld not in self._whois_referrals:
            await _LIMITER.wait(WHOIS_IANA, self.min_interval)
            refer = parse_whois(await whois_query(WHOIS_IANA, tld))
            found = refer.get("whois") or refer.get("refer")
            host = found[0].lower().rstrip(".") if found else ""
            self._whois_referrals[tld] = host if _WHOIS_HOST.fullmatch(host) else None
        return self._whois_referrals[tld]

    # --- Fetch / parse ------------------------------------------------------------------

    async def _rdap_get(self, client: httpx.AsyncClient, url: str) -> Payload | None:
        try:
            # Registries redirect between each other; RDAP sends no key.
            response = await self._request(
                client,
                "GET",
                url,
                headers={"Accept": "application/rdap+json"},
                follow_redirects=True,
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return None
            raise
        data: Payload = response.json()
        return data

    async def fetch(self, ioc: Ioc, client: httpx.AsyncClient) -> Any:
        if ioc.type.is_ip:
            server = await self._ip_server(ioc.value, client)
            if server is None:
                return {"protocol": "none"}
            url = f"{server.rstrip('/')}/ip/{ioc.value}"
            data = await self._rdap_get(client, url)
            return None if data is None else {"protocol": "rdap", "url": url, "data": data}

        labels = ioc.value.split(".")
        tld = labels[-1]
        # Registrable domain is usually the last two labels; try three on a miss
        # (e.g. co.uk-style zones) — no Public Suffix List dependency needed.
        candidates = [".".join(labels[-n:]) for n in (2, 3) if n <= len(labels)]
        server = await self._domain_server(tld, client)
        if server is not None:
            for domain in candidates:
                url = f"{server.rstrip('/')}/domain/{domain}"
                if (data := await self._rdap_get(client, url)) is not None:
                    return {"protocol": "rdap", "url": url, "data": data}
            return None

        whois_server = await self._whois_server(tld)
        if whois_server is None:
            return {"protocol": "none"}
        await _LIMITER.wait(whois_server, self.min_interval)
        text = await whois_query(whois_server, candidates[0])
        return {"protocol": "whois", "server": whois_server, "text": text}

    def parse(self, ioc: Ioc, data: Any) -> SourceResult:
        if data is None:
            return self.result(ioc, SourceVerdict.NOT_FOUND, summary="Не найден в реестре")
        protocol = data.get("protocol")
        if protocol == "none":
            return self.result(
                ioc, SourceVerdict.UNSUPPORTED, summary="Для этой зоны нет RDAP и WHOIS"
            )
        if protocol == "whois":
            return self._parse_whois(ioc, data["text"], data.get("server"))
        if ioc.type.is_ip:
            return self._parse_ip(ioc, data["data"], data.get("url"))
        return self._parse_domain(ioc, data["data"], data.get("url"))

    def _domain_tags(self, created: datetime | None, expires: datetime | None) -> list[str]:
        now = self.now()
        tags = []
        if created and now - created <= timedelta(days=NEW_DOMAIN_DAYS):
            tags.append("new-domain")
        if expires and timedelta(0) <= expires - now <= timedelta(days=EXPIRING_DAYS):
            tags.append("expiring")
        return tags

    def _domain_result(
        self,
        ioc: Ioc,
        *,
        created: datetime | None,
        expires: datetime | None,
        registrar: str | None,
        details: Payload,
        evidence_url: str | None,
    ) -> SourceResult:
        return self.result(
            ioc,
            SourceVerdict.UNRATED,
            summary=(
                f"Зарегистрирован {short_date(created)} · регистратор {registrar or '—'} · "
                f"оплачен до {short_date(expires)}"
            ),
            details={
                "registered": created.isoformat() if created else None,
                "expires": expires.isoformat() if expires else None,
                "registrar": registrar,
                **details,
            },
            tags=self._domain_tags(created, expires),
            evidence_url=evidence_url,
        )

    def _parse_domain(self, ioc: Ioc, data: Payload, url: str | None) -> SourceResult:
        events = _events(data)
        registrar = _entity(data, "registrar")
        return self._domain_result(
            ioc,
            created=events.get("registration"),
            expires=events.get("expiration"),
            registrar=_vcard(registrar, "fn") if registrar else None,
            details={
                "domain": str(data.get("ldhName", "")).lower(),
                "updated": (u.isoformat() if (u := events.get("last changed")) else None),
                "status": data.get("status") or [],
                "nameservers": [
                    str(ns.get("ldhName", "")).lower() for ns in data.get("nameservers") or []
                ],
                "dnssec": bool((data.get("secureDNS") or {}).get("delegationSigned")),
                "protocol": "rdap",
            },
            evidence_url=url,
        )

    def _parse_whois(self, ioc: Ioc, text: str, server: str | None) -> SourceResult:
        fields = parse_whois(text)
        if not fields.get("domain") and _WHOIS_NOT_FOUND.search(text):
            return self.result(ioc, SourceVerdict.NOT_FOUND, summary="Не найден в реестре (WHOIS)")

        def first(*keys: str) -> str | None:
            return next((fields[k][0] for k in keys if fields.get(k)), None)

        return self._domain_result(
            ioc,
            created=parse_dt(first("created", "creation date", "registered")),
            expires=parse_dt(first("paid-till", "registry expiry date", "expiration date")),
            registrar=first("registrar"),
            details={
                "domain": (first("domain", "domain name") or "").lower(),
                "status": fields.get("state") or fields.get("domain status") or [],
                "nameservers": [
                    ns.rstrip(".").lower()
                    for ns in fields.get("nserver") or fields.get("name server") or []
                ],
                "protocol": "whois",
                "whois_server": server,
            },
            evidence_url=None,
        )

    def _parse_ip(self, ioc: Ioc, data: Payload, url: str | None) -> SourceResult:
        registrant = next(
            (
                e
                for e in data.get("entities") or []
                if "registrant" in (e.get("roles") or []) and _vcard(e, "kind") == "org"
            ),
            _entity(data, "registrant"),
        )
        abuse = _entity(data, "abuse")
        cidrs = [
            f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}"
            for c in data.get("cidr0_cidrs") or []
        ]
        org = _vcard(registrant, "fn") if registrant else None
        network = str(data.get("name") or "—")
        country = str(data.get("country") or "—")
        return self.result(
            ioc,
            SourceVerdict.UNRATED,
            summary=f"Сеть {network} · {country} · {org or '—'}",
            details={
                "network": data.get("name"),
                "range": f"{data.get('startAddress')} – {data.get('endAddress')}",
                "cidr": cidrs,
                "country": data.get("country"),
                "organization": org,
                "abuse_email": _vcard(abuse, "email") if abuse else None,
                "registered": (r.isoformat() if (r := _events(data).get("registration")) else None),
                "protocol": "rdap",
            },
            evidence_url=url,
        )
