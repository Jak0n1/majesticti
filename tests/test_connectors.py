"""Connector tests on fixtures (see tests/fixtures/README.md for their origin)."""

import json
import logging
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
import respx

from majesticti.connectors import rdap as rdap_module
from majesticti.connectors.base import ApiConnector
from majesticti.connectors.crtsh import CrtShConnector
from majesticti.connectors.malwarebazaar import MalwareBazaarConnector
from majesticti.connectors.opentip import OpenTipConnector
from majesticti.connectors.otx import OtxConnector
from majesticti.connectors.rdap import RdapConnector, parse_whois
from majesticti.connectors.threatfox import ThreatFoxConnector
from majesticti.connectors.urlhaus import UrlhausConnector
from majesticti.core.models import AggregateVerdict, Ioc, IocType, SourceVerdict
from majesticti.core.verdict import aggregate

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 10, 16, 12, 0, tzinfo=UTC)
KEY = "test-key-0123456789"

SHA = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
MD5 = "84c82835a5d21bbcf75a61706d8ab549"


def load(source: str, name: str) -> Any:
    return json.loads((FIXTURES / source / f"{name}.json").read_text(encoding="utf-8"))


def text(source: str, name: str) -> str:
    return (FIXTURES / source / name).read_text(encoding="utf-8")


def ioc(value: str, kind: IocType) -> Ioc:
    return Ioc(value=value, type=kind)


def frozen[C: ApiConnector](connector: C, now: datetime = NOW) -> C:
    connector.now = lambda: now  # type: ignore[method-assign]
    return connector


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient() as c:
        yield c


# --- crt.sh (recorded) ---------------------------------------------------------------


def test_crtsh_recorded_response() -> None:
    result = frozen(CrtShConnector()).parse(
        ioc("abuse.ch", IocType.DOMAIN), load("crtsh", "abuse_ch")
    )
    assert result.verdict is SourceVerdict.UNRATED
    assert result.details["certificates"] == 40
    assert "SwissSign AG" in result.details["issuers"]
    assert result.evidence_url == "https://crt.sh/?q=abuse.ch"


def test_crtsh_new_domain_tag_and_subdomains() -> None:
    entries = [
        {
            "not_before": "2026-10-10T00:00:00",
            "name_value": "new-shop.ru\n*.new-shop.ru\nwww.new-shop.ru",
            "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
        }
    ]
    result = frozen(CrtShConnector()).parse(ioc("new-shop.ru", IocType.DOMAIN), entries)
    assert result.tags == ["new-domain"]
    assert result.details["subdomains"] == ["www.new-shop.ru"]
    assert result.details["issuers"] == ["Let's Encrypt"]
    assert result.details["issued_last_30_days"] == 1


def test_crtsh_empty() -> None:
    result = CrtShConnector().parse(ioc("x.ru", IocType.DOMAIN), load("crtsh", "empty"))
    assert result.verdict is SourceVerdict.NOT_FOUND


@respx.mock
async def test_crtsh_fetch_and_empty_body(client: httpx.AsyncClient) -> None:
    route = respx.get("https://crt.sh/").mock(return_value=httpx.Response(200, json=[]))
    result = await CrtShConnector().lookup(ioc("x.ru", IocType.DOMAIN), client)
    assert result.verdict is SourceVerdict.NOT_FOUND
    query = parse_qs(route.calls.last.request.url.query.decode())
    assert query == {"q": ["x.ru"], "output": ["json"]}
    route.mock(return_value=httpx.Response(200, content=b"  "))
    result = await CrtShConnector().lookup(ioc("x.ru", IocType.DOMAIN), client)
    assert result.verdict is SourceVerdict.ERROR and result.details["error"] == "unavailable"


# --- RDAP / WHOIS (recorded) -----------------------------------------------------------


def test_rdap_domain_recorded() -> None:
    data = {
        "protocol": "rdap",
        "url": "https://rdap/x",
        "data": load("rdap", "domain_kaspersky_com"),
    }
    result = frozen(RdapConnector()).parse(ioc("kaspersky.com", IocType.DOMAIN), data)
    assert result.verdict is SourceVerdict.UNRATED
    assert result.details["registered"].startswith("1997-10-09")
    assert "RU-CENTER" in result.details["registrar"]
    assert result.details["nameservers"][0] == "ns1.kasperskylabs.net"
    assert result.tags == []


def test_rdap_expiring_tag() -> None:
    data = {"protocol": "rdap", "data": load("rdap", "domain_kaspersky_com")}
    connector = frozen(RdapConnector(), datetime(2027, 10, 1, tzinfo=UTC))
    assert connector.parse(ioc("kaspersky.com", IocType.DOMAIN), data).tags == ["expiring"]


def test_rdap_ip_recorded() -> None:
    data = {"protocol": "rdap", "data": load("rdap", "ip_77_88_8_8")}
    result = RdapConnector().parse(ioc("77.88.8.8", IocType.IPV4), data)
    assert "YANDEX LLC" in result.summary
    assert result.details["abuse_email"] == "abuse@yandex.ru"
    assert result.details["cidr"] == ["77.88.8.0/24"]
    v6 = RdapConnector().parse(
        ioc("2a02:6b8::feed:ff", IocType.IPV6),
        {"protocol": "rdap", "data": load("rdap", "ipv6_2a02_6b8")},
    )
    assert v6.verdict is SourceVerdict.UNRATED and v6.details["country"] == "RU"


def test_whois_ru_recorded() -> None:
    data = {
        "protocol": "whois",
        "server": "whois.tcinet.ru",
        "text": text("rdap", "whois_kaspersky_ru.txt"),
    }
    result = frozen(RdapConnector()).parse(ioc("kaspersky.ru", IocType.DOMAIN), data)
    assert result.details["registrar"] == "RU-CENTER-RU"
    assert result.details["registered"].startswith("1998-12-25")
    assert len(result.details["nameservers"]) == 3
    assert result.details["protocol"] == "whois"


def test_whois_not_found_and_special_payloads() -> None:
    connector = RdapConnector()
    domain = ioc("nope.ru", IocType.DOMAIN)
    not_found = {"protocol": "whois", "text": text("rdap", "whois_not_found_ru.txt")}
    assert connector.parse(domain, not_found).verdict is SourceVerdict.NOT_FOUND
    assert connector.parse(domain, None).verdict is SourceVerdict.NOT_FOUND
    assert connector.parse(domain, {"protocol": "none"}).verdict is SourceVerdict.UNSUPPORTED


def test_parse_whois_skips_comments() -> None:
    assert parse_whois("% comment\ndomain: X.RU\nnserver: a.\nnserver: b.\nempty:\n") == {
        "domain": ["X.RU"],
        "nserver": ["a.", "b."],
    }


@pytest.fixture
def rdap_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[tuple[str, str]]]:
    """Preloaded bootstrap, no rate-limit sleeps, fake WHOIS; yields WHOIS queries made."""
    far = NOW.replace(year=2100)
    monkeypatch.setattr(RdapConnector, "min_interval", 0.0)
    monkeypatch.setattr(
        RdapConnector,
        "_bootstrap",
        {
            "dns": (far, [[["com", "uk"], ["https://rdap.test/"]]]),
            "ipv4": (far, [[["77.0.0.0/8"], ["https://rdap.ripe.test/"]]]),
            "ipv6": (far, [[["2a00::/12"], ["https://rdap.ripe.test/"]]]),
        },
    )
    monkeypatch.setattr(RdapConnector, "_whois_referrals", {})
    queries: list[tuple[str, str]] = []
    answers = {
        ("whois.iana.org", "io"): "refer: whois.nic.io\n",
        ("whois.iana.org", "zz"): "domain: ZZ\n",
    }

    async def fake_whois(server: str, query: str, limit_s: float = 10) -> str:
        queries.append((server, query))
        return answers.get((server, query), "domain: X\nregistrar: R\ncreated: 2026-10-01\n")

    monkeypatch.setattr(rdap_module, "whois_query", fake_whois)
    yield queries


@respx.mock
async def test_rdap_fetch_domain_tries_registrable_domain(
    client: httpx.AsyncClient, rdap_env: list[tuple[str, str]]
) -> None:
    ok = httpx.Response(200, json=load("rdap", "domain_kaspersky_com"))
    respx.get("https://rdap.test/domain/evil.com").mock(return_value=ok)
    result = await RdapConnector().lookup(ioc("login.mail.evil.com", IocType.DOMAIN), client)
    assert result.verdict is SourceVerdict.UNRATED and result.details["protocol"] == "rdap"

    respx.get("https://rdap.test/domain/co.uk").mock(return_value=httpx.Response(404))
    respx.get("https://rdap.test/domain/shop.co.uk").mock(return_value=ok)
    result = await RdapConnector().lookup(ioc("shop.co.uk", IocType.DOMAIN), client)
    assert result.verdict is SourceVerdict.UNRATED

    respx.get("https://rdap.test/domain/missing.com").mock(return_value=httpx.Response(404))
    result = await RdapConnector().lookup(ioc("missing.com", IocType.DOMAIN), client)
    assert result.verdict is SourceVerdict.NOT_FOUND


@respx.mock
async def test_rdap_fetch_ip(client: httpx.AsyncClient, rdap_env: list[tuple[str, str]]) -> None:
    respx.get("https://rdap.ripe.test/ip/77.88.8.8").mock(
        return_value=httpx.Response(200, json=load("rdap", "ip_77_88_8_8"))
    )
    result = await RdapConnector().lookup(ioc("77.88.8.8", IocType.IPV4), client)
    assert result.details["organization"] == "YANDEX LLC"
    result = await RdapConnector().lookup(ioc("8.8.8.8", IocType.IPV4), client)
    assert result.verdict is SourceVerdict.UNSUPPORTED  # not covered by the bootstrap stub


async def test_rdap_whois_fallback(
    client: httpx.AsyncClient, rdap_env: list[tuple[str, str]]
) -> None:
    result = await RdapConnector().lookup(ioc("www.evil.ru", IocType.DOMAIN), client)
    assert result.details["protocol"] == "whois" and result.details["registrar"] == "R"
    await RdapConnector().lookup(ioc("evil.io", IocType.DOMAIN), client)
    await RdapConnector().lookup(ioc("again.io", IocType.DOMAIN), client)
    result = await RdapConnector().lookup(ioc("evil.zz", IocType.DOMAIN), client)
    assert result.verdict is SourceVerdict.UNSUPPORTED
    assert rdap_env == [
        ("whois.tcinet.ru", "evil.ru"),
        ("whois.iana.org", "io"),
        ("whois.nic.io", "evil.io"),
        ("whois.nic.io", "again.io"),  # referral cached
        ("whois.iana.org", "zz"),
    ]


async def test_rdap_bootstrap_download(
    client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(RdapConnector, "_bootstrap", {})
    with respx.mock:
        route = respx.get("https://data.iana.org/rdap/dns.json").mock(
            return_value=httpx.Response(200, json={"services": [[["com"], ["https://rdap.test/"]]]})
        )
        respx.get("https://rdap.test/domain/a.com").mock(return_value=httpx.Response(404))
        await RdapConnector().lookup(ioc("a.com", IocType.DOMAIN), client)
        await RdapConnector().lookup(ioc("a.com", IocType.DOMAIN), client)
    assert route.call_count == 1  # cached for a day


# --- URLhaus (doc-based) -----------------------------------------------------------------


def test_urlhaus_parse() -> None:
    c = UrlhausConnector(api_key=KEY)
    url = c.parse(
        ioc("http://update-check.xyz/payload.bin", IocType.URL), load("urlhaus", "doc_url_ok")
    )
    assert url.verdict is SourceVerdict.MALICIOUS and url.tags == ["elf", "mozi"]
    assert url.related[0].value == SHA and url.evidence_url
    host = c.parse(ioc("update-check.xyz", IocType.DOMAIN), load("urlhaus", "doc_host_ok"))
    assert host.verdict is SourceVerdict.MALICIOUS and host.details["online"] == 1
    assert len(host.related) == 2
    offline = load("urlhaus", "doc_host_ok")
    for u in offline["urls"]:
        u["url_status"] = "offline"
    offline_result = c.parse(ioc("update-check.xyz", IocType.DOMAIN), offline)
    assert offline_result.verdict is SourceVerdict.SUSPICIOUS
    payload = c.parse(ioc(SHA, IocType.SHA256), load("urlhaus", "doc_payload_ok"))
    assert payload.verdict is SourceVerdict.MALICIOUS and "WannaCry" in payload.summary
    none = c.parse(ioc("x.ru", IocType.DOMAIN), load("urlhaus", "doc_no_results"))
    assert none.verdict is SourceVerdict.NOT_FOUND
    bad = c.parse(ioc("x.ru", IocType.DOMAIN), {"query_status": "invalid_host"})
    assert bad.verdict is SourceVerdict.ERROR


@respx.mock
async def test_urlhaus_requests(client: httpx.AsyncClient) -> None:
    routes = {
        name: respx.post(f"https://urlhaus-api.abuse.ch/v1/{name}/").mock(
            return_value=httpx.Response(200, json={"query_status": "no_results"})
        )
        for name in ("url", "host", "payload")
    }
    c = UrlhausConnector(api_key=KEY)
    await c.lookup(ioc("http://a.ru/x", IocType.URL), client)
    await c.lookup(ioc("8.8.8.8", IocType.IPV4), client)
    await c.lookup(ioc(MD5, IocType.MD5), client)

    def form(name: str) -> dict[str, list[str]]:
        return parse_qs(routes[name].calls.last.request.content.decode())

    assert routes["url"].calls.last.request.headers["Auth-Key"] == KEY
    assert form("url") == {"url": ["http://a.ru/x"]}
    assert form("host") == {"host": ["8.8.8.8"]}
    assert form("payload") == {"md5_hash": [MD5]}


# --- MalwareBazaar (doc-based) -----------------------------------------------------------


@respx.mock
async def test_malwarebazaar(client: httpx.AsyncClient) -> None:
    route = respx.post("https://mb-api.abuse.ch/api/v1/").mock(
        return_value=httpx.Response(200, json=load("malwarebazaar", "doc_ok"))
    )
    c = MalwareBazaarConnector(api_key=KEY)
    result = await c.lookup(ioc(MD5, IocType.MD5), client)
    assert result.verdict is SourceVerdict.MALICIOUS and "WannaCry" in result.summary
    assert result.evidence_url == f"https://bazaar.abuse.ch/sample/{SHA}/"
    form = parse_qs(route.calls.last.request.content.decode())
    assert form == {"query": ["get_info"], "hash": [MD5]}
    missing = c.parse(ioc(MD5, IocType.MD5), load("malwarebazaar", "doc_hash_not_found"))
    assert missing.verdict is SourceVerdict.NOT_FOUND
    illegal = c.parse(ioc(MD5, IocType.MD5), {"query_status": "illegal_hash"})
    assert illegal.verdict is SourceVerdict.ERROR


# --- ThreatFox (doc-based) ----------------------------------------------------------------


def test_threatfox_parse() -> None:
    c = ThreatFoxConnector(api_key=KEY)
    data = load("threatfox", "doc_search_ioc_ok")
    ip = c.parse(ioc("77.91.124.20", IocType.IPV4), data)
    assert ip.verdict is SourceVerdict.MALICIOUS and "RedLine Stealer" in ip.summary
    assert ip.details["entries"] == 1  # 77.91.124.200:80 is not a match
    low = c.parse(ioc("77.91.124.200", IocType.IPV4), data)
    assert low.verdict is SourceVerdict.SUSPICIOUS  # confidence 50
    assert c.parse(ioc("other.ru", IocType.DOMAIN), data).verdict is SourceVerdict.NOT_FOUND
    sample = c.parse(ioc(SHA, IocType.SHA256), load("threatfox", "doc_search_hash_ok"))
    assert sample.verdict is SourceVerdict.MALICIOUS
    assert [r.value for r in sample.related] == ["c2-relay.top"]
    none = c.parse(ioc("x.ru", IocType.DOMAIN), load("threatfox", "doc_no_result"))
    assert none.verdict is SourceVerdict.NOT_FOUND
    weird = c.parse(ioc("x.ru", IocType.DOMAIN), {"query_status": "x"})
    assert weird.verdict is SourceVerdict.ERROR


@respx.mock
async def test_threatfox_requests(client: httpx.AsyncClient) -> None:
    route = respx.post("https://threatfox-api.abuse.ch/api/v1/").mock(
        return_value=httpx.Response(200, json={"query_status": "no_result"})
    )
    c = ThreatFoxConnector(api_key=KEY)
    await c.lookup(ioc("evil.ru", IocType.DOMAIN), client)
    assert json.loads(route.calls.last.request.content) == {
        "query": "search_ioc",
        "search_term": "evil.ru",
    }
    await c.lookup(ioc(SHA, IocType.SHA256), client)
    assert json.loads(route.calls.last.request.content) == {"query": "search_hash", "hash": SHA}


# --- OpenTIP (doc-based) ------------------------------------------------------------------


def test_opentip_zones() -> None:
    c = OpenTipConnector(api_key=KEY)
    red = c.parse(ioc(SHA, IocType.SHA256), load("opentip", "doc_hash_red"))
    assert red.verdict is SourceVerdict.MALICIOUS and red.summary == "Красная зона: Malware"
    assert red.related[0].value == "drop.evil.top/wc.exe"
    orange = c.parse(ioc("update-check.xyz", IocType.DOMAIN), load("opentip", "doc_domain_orange"))
    assert orange.verdict is SourceVerdict.SUSPICIOUS and orange.tags == ["untrusted"]
    assert [(r.value, r.verdict) for r in orange.related] == [
        ("185.244.25.11", SourceVerdict.MALICIOUS),
        ("8.8.8.8", SourceVerdict.BENIGN),
    ]
    grey = c.parse(ioc("94.232.41.105", IocType.IPV4), load("opentip", "doc_ip_grey"))
    assert grey.verdict is SourceVerdict.UNRATED and grey.summary == "Серая зона: Known"
    yellow = c.parse(
        ioc("http://ads.example-cdn.net/x", IocType.URL), load("opentip", "doc_url_yellow")
    )
    assert yellow.tags == ["adware/riskware"] and yellow.details["categories"] == ["Adware"]
    assert c.parse(ioc(SHA, IocType.SHA256), None).verdict is SourceVerdict.NOT_FOUND


def test_opentip_unknown_zone_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        result = OpenTipConnector(api_key=KEY).parse(
            ioc("x.ru", IocType.DOMAIN), {"Zone": "Purple"}
        )
    assert result.verdict is SourceVerdict.UNRATED and "Purple" in caplog.text


def test_opentip_related_red_does_not_make_ioc_malicious() -> None:
    """TZ F-VD-10: a red DNS resolution does not turn an orange domain red."""
    domain = ioc("update-check.xyz", IocType.DOMAIN)
    result = OpenTipConnector(api_key=KEY).parse(domain, load("opentip", "doc_domain_orange"))
    agg = aggregate(domain, [result])
    assert agg.verdict is AggregateVerdict.UNKNOWN and agg.suspicious_sources == ["opentip"]


@respx.mock
async def test_opentip_requests(client: httpx.AsyncClient) -> None:
    route = respx.get("https://opentip.kaspersky.com/api/v1/search/hash").mock(
        return_value=httpx.Response(404)
    )
    c = OpenTipConnector(api_key=KEY, daily_limit=100)
    result = await c.lookup(ioc(MD5, IocType.MD5), client)
    assert result.verdict is SourceVerdict.NOT_FOUND
    request = route.calls.last.request
    assert request.headers["x-api-key"] == KEY and request.url.params["request"] == MD5
    assert c.cache_ttl_for(ioc(MD5, IocType.MD5)) == timedelta(hours=72)
    assert c.cache_ttl_for(ioc("x.ru", IocType.DOMAIN)) == timedelta(hours=24)
    respx.get("https://opentip.kaspersky.com/api/v1/search/ip").mock(
        return_value=httpx.Response(403)
    )
    denied = await c.lookup(ioc("8.8.8.8", IocType.IPV4), client)
    assert denied.details["error"] == "auth"


# --- OTX (doc-based) ----------------------------------------------------------------------


def test_otx_parse() -> None:
    c = OtxConnector(api_key=KEY)
    hit = c.parse(ioc("77.91.124.20", IocType.IPV4), load("otx", "doc_pulses"))
    assert hit.verdict is SourceVerdict.SUSPICIOUS
    assert hit.tags == ["RedLine Stealer", "TA-Example"]
    assert hit.evidence_url == "https://otx.alienvault.com/indicator/ip/77.91.124.20"
    white = c.parse(ioc("google.com", IocType.DOMAIN), load("otx", "doc_whitelisted"))
    assert white.verdict is SourceVerdict.BENIGN
    empty = c.parse(ioc("nothing-here.ru", IocType.DOMAIN), load("otx", "doc_empty"))
    assert empty.verdict is SourceVerdict.NOT_FOUND
    assert c.parse(ioc("x.ru", IocType.DOMAIN), None).verdict is SourceVerdict.NOT_FOUND


@respx.mock
async def test_otx_requests(client: httpx.AsyncClient) -> None:
    api = "https://otx.alienvault.com/api/v1/indicators"
    empty = httpx.Response(200, json=load("otx", "doc_empty"))
    routes = [
        respx.get(f"{api}/domain/evil.ru/general").mock(return_value=empty),
        respx.get(f"{api}/hostname/mail.evil.ru/general").mock(return_value=empty),
        respx.get(f"{api}/file/{MD5}/general").mock(return_value=empty),
        respx.get(f"{api}/url/http%3A%2F%2Fa.ru%2Fx/general").mock(return_value=empty),
    ]
    c = OtxConnector(api_key=KEY)
    for value, kind in [
        ("evil.ru", IocType.DOMAIN),
        ("mail.evil.ru", IocType.DOMAIN),
        (MD5, IocType.MD5),
        ("http://a.ru/x", IocType.URL),
    ]:
        assert (await c.lookup(ioc(value, kind), client)).verdict is SourceVerdict.NOT_FOUND
    assert all(r.call_count == 1 for r in routes)
    assert routes[0].calls.last.request.headers["X-OTX-API-KEY"] == KEY
    respx.get(f"{api}/IPv6/2001:db8::1/general").mock(return_value=httpx.Response(404))
    v6 = await c.lookup(ioc("2001:db8::1", IocType.IPV6), client)
    assert v6.verdict is SourceVerdict.NOT_FOUND
