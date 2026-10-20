"""Connector tests on fixtures (see tests/fixtures/README.md for their origin)."""

import json
import logging
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
import respx

from majesticti.connectors.base import ApiConnector
from majesticti.connectors.crtsh import CrtShConnector
from majesticti.connectors.malwarebazaar import MalwareBazaarConnector, _sandboxes
from majesticti.connectors.opentip import OpenTipConnector
from majesticti.connectors.otx import OtxConnector
from majesticti.connectors.rdap import RdapConnector
from majesticti.connectors.shodan import ShodanConnector, _software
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


# --- RDAP (recorded) -----------------------------------------------------------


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


def test_rdap_not_found_and_special_payloads() -> None:
    connector = RdapConnector()
    domain = ioc("nope.com", IocType.DOMAIN)
    assert connector.parse(domain, None).verdict is SourceVerdict.NOT_FOUND
    assert connector.parse(domain, {"protocol": "none"}).verdict is SourceVerdict.UNSUPPORTED


@pytest.fixture
def rdap_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Preloaded bootstrap, no rate-limit sleeps."""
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


@respx.mock
async def test_rdap_fetch_domain_tries_registrable_domain(
    client: httpx.AsyncClient, rdap_env: None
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
async def test_rdap_fetch_ip(client: httpx.AsyncClient, rdap_env: None) -> None:
    respx.get("https://rdap.ripe.test/ip/77.88.8.8").mock(
        return_value=httpx.Response(200, json=load("rdap", "ip_77_88_8_8"))
    )
    result = await RdapConnector().lookup(ioc("77.88.8.8", IocType.IPV4), client)
    assert result.details["organization"] == "YANDEX LLC"
    result = await RdapConnector().lookup(ioc("8.8.8.8", IocType.IPV4), client)
    assert result.verdict is SourceVerdict.UNSUPPORTED  # not covered by the bootstrap stub


@respx.mock
async def test_rdap_zone_without_rdap(client: httpx.AsyncClient, rdap_env: None) -> None:
    # .ru/.su/.рф have no RDAP; WHOIS (plain TCP/43) is not used, so nothing is queried.
    for domain in ("www.evil.ru", "evil.xn--p1ai", "evil.io"):
        result = await RdapConnector().lookup(ioc(domain, IocType.DOMAIN), client)
        assert result.verdict is SourceVerdict.UNSUPPORTED
    assert not respx.calls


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


# --- Real IOCs from the recorded responses (2026-10-18) ------------------------------------

EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
UNKNOWN_SHA = "0" * 63 + "1"
URLHAUS_URL = "http://210.208.110.21:43957/i"
URLHAUS_IP = "210.208.110.21"
URLHAUS_PAYLOAD = "9fb4f16cfab9a9a277d18c537a9eb1f8e91f28466daa4a4e2285756649f40dfe"
MB_SHA = "6e3a2ed562c0ea2e258556f2cff109b6f8a0f08f5a1d7cb6226f0c5ac9b9d728"
MB_MD5 = "49136c8e451175b66e1e16f46ffbb401"
TF_DOMAIN = "bociljp.xyz"  # ClearFake in ThreatFox, Green zone in OpenTIP
TF_IP = "193.233.75.115"  # stored in ThreatFox as ip:port
TF_URL = "https://g94.9win.cyou/mr/"
TF_SHA = "35c51e94327280ce3f6b3d6814d27f8024fa332309e440ed30adcf70da067152"  # AMOS payload
TF_MD5 = "019a454a178d7c22cb9770d5722c1873"  # ValleyRAT sample with a linked C2


# --- URLhaus (recorded) ----------------------------------------------------------------------


def test_urlhaus_recorded() -> None:
    c = UrlhausConnector(api_key=KEY)
    url = c.parse(ioc(URLHAUS_URL, IocType.URL), load("urlhaus", "url_online"))
    assert url.verdict is SourceVerdict.MALICIOUS and "online" in url.summary
    assert url.related[0].kind == "file"
    assert url.evidence_url == "https://urlhaus.abuse.ch/url/3951854/"
    host = c.parse(ioc(URLHAUS_IP, IocType.IPV4), load("urlhaus", "host_ip"))
    assert host.verdict is SourceVerdict.MALICIOUS and host.details["online"] == 1
    assert "Mozi" in host.tags and len(host.related) == 10  # MAX_RELATED of 22
    payload = c.parse(ioc(URLHAUS_PAYLOAD, IocType.SHA256), load("urlhaus", "payload_ok"))
    assert payload.verdict is SourceVerdict.MALICIOUS
    assert payload.details["file_type"] == "jar"  # file_type "unknown" → magika
    assert [r.kind for r in payload.related] == ["url"]
    assert url.families == payload.families == []  # no signature recorded for these
    for name, value, kind in [
        ("host_not_found", "kaspersky.ru", IocType.DOMAIN),
        ("url_not_found", "https://kaspersky.ru/", IocType.URL),
        ("payload_sha256", MB_SHA, IocType.SHA256),
    ]:
        assert c.parse(ioc(value, kind), load("urlhaus", name)).verdict is SourceVerdict.NOT_FOUND
    bad = c.parse(ioc("x.ru", IocType.DOMAIN), {"query_status": "invalid_host"})
    assert bad.verdict is SourceVerdict.ERROR


def test_urlhaus_offline_only_host_is_suspicious() -> None:
    """Honeypots log example.com as a download target: only offline URLs → suspicious, not
    malicious. The user's allowlist is the way to silence such hosts."""
    result = UrlhausConnector(api_key=KEY).parse(
        ioc("example.com", IocType.DOMAIN), load("urlhaus", "host_offline_only")
    )
    assert result.verdict is SourceVerdict.SUSPICIOUS and result.details["online"] == 0
    assert "honeypot" in result.tags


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


# --- MalwareBazaar (recorded) ----------------------------------------------------------------


@respx.mock
async def test_malwarebazaar(client: httpx.AsyncClient) -> None:
    route = respx.post("https://mb-api.abuse.ch/api/v1/").mock(
        return_value=httpx.Response(200, json=load("malwarebazaar", "md5_ok"))
    )
    c = MalwareBazaarConnector(api_key=KEY)
    result = await c.lookup(ioc(MB_MD5, IocType.MD5), client)
    assert result.verdict is SourceVerdict.MALICIOUS
    # The honeypot upload is named after its own hash: not repeated in the summary.
    assert result.summary == "malware · sh · впервые 2026-10-18"
    assert result.details["sha256"] == MB_SHA and "honeypot" in result.tags
    assert result.evidence_url == f"https://bazaar.abuse.ch/sample/{MB_SHA}/"
    form = parse_qs(route.calls.last.request.content.decode())
    assert form == {"query": ["get_info"], "hash": [MB_MD5]}
    by_sha = c.parse(ioc(MB_SHA, IocType.SHA256), load("malwarebazaar", "sha256_ok"))
    assert by_sha.details == result.details
    missing = c.parse(ioc(UNKNOWN_SHA, IocType.SHA256), load("malwarebazaar", "not_found"))
    assert missing.verdict is SourceVerdict.NOT_FOUND
    illegal = c.parse(ioc(MD5, IocType.MD5), {"query_status": "illegal_hash"})
    assert illegal.verdict is SourceVerdict.ERROR


def _sandbox_table(result: Any) -> dict[str, tuple[str, str | None]]:
    return {r.service: (r.verdict.value, r.label) for r in result.sandboxes}


def test_malwarebazaar_sandboxes() -> None:
    """vendor_intel, recorded: every vendor in its own shape, read by meaning."""
    c = MalwareBazaarConnector(api_key=KEY)
    data = load("malwarebazaar", "sha256_sandboxes")
    formbook = c.parse(ioc(data["data"][0]["sha256_hash"], IocType.SHA256), data)
    table = _sandbox_table(formbook)
    assert table["ANY.RUN"] == ("malicious", "Malicious activity")
    assert table["Triage"] == ("malicious", "10/10")  # a score, no verdict word
    assert table["ReversingLabs"] == ("malicious", "MALICIOUS, 18 из 36 движков")
    assert table["vxCube"] == ("malicious", "malware2 (100%)")
    assert table["Spamhaus HBL"] == ("suspicious", "suspicious")
    assert table["CAPE"] == ("unrated", None)  # only a report link
    # Most severe first, then by name; families and links kept.
    assert [r.verdict.value for r in formbook.sandboxes][:6] == ["malicious"] * 6
    triage = next(r for r in formbook.sandboxes if r.service == "Triage")
    assert (
        triage.family == "formbook" and triage.url == "https://tria.ge/reports/261019-qagblafg84/"
    )
    assert formbook.verdict is SourceVerdict.MALICIOUS  # sandboxes never change the verdict

    # A signed sample MalwareBazaar lists as ValleyRAT, most sandboxes call clean: shown as is.
    assert formbook.families == []  # no signature; the sandboxes name the family
    data = load("malwarebazaar", "sha256_valleyrat")
    valley_result = c.parse(ioc(data["data"][0]["sha256_hash"], IocType.SHA256), data)
    assert valley_result.families == ["ValleyRAT"]
    valley = _sandbox_table(valley_result)
    assert valley["Intezer"] == ("benign", "trusted")
    assert valley["ReversingLabs"] == ("benign", "KNOWN, 0 из 36 движков")
    assert valley["vxCube"] == ("benign", "clean1 (0%)")
    assert valley["Triage"] == ("unrated", "1/10")  # a low score is not a "clean" verdict


def test_malwarebazaar_sandbox_shapes() -> None:
    reports = _sandboxes(
        {
            "ReversingLabs": {"status": "UNKNOWN", "scanner_count": "5", "scanner_match": "0"},
            "ANY.RUN": [
                {"verdict": "No threats detected", "analysis_url": "https://app.any.run/a"},
                {"verdict": "Malicious activity", "analysis_url": "https://app.any.run/b"},
            ],
            "Empty": {"detection": None, "link": None},
            "Odd": "not a dict",
            "New_Vendor": {"verdict": "LIKELY_MALICIOUS", "report_link": "javascript:alert(1)"},
        }
    )
    table = {r.service: r for r in reports}
    assert set(table) == {"ReversingLabs", "ANY.RUN", "New Vendor"}  # empty and odd dropped
    assert table["ReversingLabs"].verdict is SourceVerdict.UNRATED  # "unknown" is not "known"
    # Several analyses: the most severe one speaks for the service.
    assert table["ANY.RUN"].verdict is SourceVerdict.MALICIOUS
    assert table["ANY.RUN"].url == "https://app.any.run/b"
    assert table["ANY.RUN"].label == "Malicious activity (анализов: 2)"
    assert table["New Vendor"].verdict is SourceVerdict.MALICIOUS
    assert _sandboxes(None) == [] and _sandboxes(["x"]) == []


def test_sandbox_links_are_external_only() -> None:
    c = MalwareBazaarConnector(api_key=KEY)
    data = {
        "query_status": "ok",
        "data": [
            {
                "sha256_hash": SHA,
                "vendor_intel": {
                    "A": {"verdict": "malicious", "link": "javascript:alert(1)"},
                    "B": {"verdict": "malicious", "link": "/reports/1"},
                    "C": {"verdict": "malicious", "link": "HTTPS://ok.example/r"},
                },
            }
        ],
    }
    links = {r.service: r.url for r in c.parse(ioc(SHA, IocType.SHA256), data).sandboxes}
    assert links == {"A": None, "B": None, "C": "HTTPS://ok.example/r"}


# --- ThreatFox (recorded + one synthetic file for matching rules) ----------------------------


def test_threatfox_recorded() -> None:
    c = ThreatFoxConnector(api_key=KEY)
    domain = c.parse(ioc(TF_DOMAIN, IocType.DOMAIN), load("threatfox", "domain_ok"))
    assert domain.verdict is SourceVerdict.MALICIOUS and "ClearFake" in domain.summary
    ip = c.parse(ioc(TF_IP, IocType.IPV4), load("threatfox", "ip_port"))
    assert ip.verdict is SourceVerdict.MALICIOUS and ip.details["confidence"] == 75
    url = c.parse(ioc(TF_URL, IocType.URL), load("threatfox", "url_ok"))
    assert url.verdict is SourceVerdict.MALICIOUS and url.details["malware"] == ["Vidar"]
    assert url.families == ["Vidar", "win.vidar"]  # either spelling may match ATT&CK
    none = c.parse(ioc("example.com", IocType.DOMAIN), load("threatfox", "not_found"))
    assert none.verdict is SourceVerdict.NOT_FOUND


def test_threatfox_hash_is_an_ioc_and_a_sample() -> None:
    """A hash is looked up as an IOC itself (search_ioc) and as a sample (search_hash)."""
    c = ThreatFoxConnector(api_key=KEY)
    payload = c.parse(ioc(TF_SHA, IocType.SHA256), load("threatfox", "hash_ok"))
    assert payload.verdict is SourceVerdict.MALICIOUS and "AMOS" in payload.summary
    assert payload.related == []
    sample = c.parse(ioc(TF_MD5, IocType.MD5), load("threatfox", "hash_with_c2"))
    assert sample.verdict is SourceVerdict.MALICIOUS and "ValleyRAT" in sample.summary
    assert [(r.value, r.kind) for r in sample.related] == [("47.76.205.190:443", "ip:port")]
    # Only linked C2s known: they still prove the sample malicious.
    linked_only = load("threatfox", "hash_with_c2")
    linked_only["search_ioc"] = load("threatfox", "not_found")
    assert c.parse(ioc(TF_MD5, IocType.MD5), linked_only).verdict is SourceVerdict.MALICIOUS
    missing = c.parse(ioc(UNKNOWN_SHA, IocType.SHA256), load("threatfox", "hash_not_found"))
    assert missing.verdict is SourceVerdict.NOT_FOUND
    broken = {
        "search_ioc": {"query_status": "ok", "data": []},
        "search_hash": {"query_status": "x"},
    }
    assert c.parse(ioc(TF_SHA, IocType.SHA256), broken).verdict is SourceVerdict.ERROR


def test_threatfox_matching_rules() -> None:
    """Synthetic: search_ioc returns partial matches; only exact ones (or ip:port) count."""
    c = ThreatFoxConnector(api_key=KEY)
    data = load("threatfox", "doc_search_ioc_ok")
    ip = c.parse(ioc("77.91.124.20", IocType.IPV4), data)
    assert ip.verdict is SourceVerdict.MALICIOUS and "RedLine Stealer" in ip.summary
    assert ip.details["entries"] == 1  # 77.91.124.200:80 is not a match
    low = c.parse(ioc("77.91.124.200", IocType.IPV4), data)
    assert low.verdict is SourceVerdict.SUSPICIOUS  # confidence 50
    assert c.parse(ioc("other.ru", IocType.DOMAIN), data).verdict is SourceVerdict.NOT_FOUND
    weird = c.parse(ioc("x.ru", IocType.DOMAIN), {"query_status": "x"})
    assert weird.verdict is SourceVerdict.ERROR


@respx.mock
async def test_threatfox_requests(client: httpx.AsyncClient) -> None:
    route = respx.post("https://threatfox-api.abuse.ch/api/v1/").mock(
        return_value=httpx.Response(200, json={"query_status": "no_result"})
    )
    c = ThreatFoxConnector(api_key=KEY)
    await c.lookup(ioc("evil.ru", IocType.DOMAIN), client)
    assert [json.loads(call.request.content) for call in route.calls] == [
        {"query": "search_ioc", "search_term": "evil.ru"}
    ]
    result = await c.lookup(ioc(SHA, IocType.SHA256), client)
    assert result.verdict is SourceVerdict.NOT_FOUND
    assert [json.loads(call.request.content) for call in route.calls[1:]] == [
        {"query": "search_ioc", "search_term": SHA},
        {"query": "search_hash", "hash": SHA},
    ]


# --- OpenTIP (recorded + synthetic Orange/Yellow with related objects) -----------------------


def test_opentip_recorded() -> None:
    c = frozen(OpenTipConnector(api_key=KEY))
    red = c.parse(ioc(EICAR, IocType.SHA256), load("opentip", "hash_red"))
    assert red.verdict is SourceVerdict.MALICIOUS
    assert red.summary.startswith("Красная зона: Malware · ")
    assert red.summary.endswith(" и ещё 46") and "EICAR-Test-File" in red.details["detections"]
    assert red.related == []  # DetectionsInfo entries are not related objects
    ip = c.parse(ioc(TF_IP, IocType.IPV4), load("opentip", "ip"))
    assert ip.verdict is SourceVerdict.MALICIOUS and ip.summary == "Красная зона"  # "known" hidden
    assert ip.details["status"] == "known"
    url = c.parse(ioc(TF_URL, IocType.URL), load("opentip", "url"))
    assert url.verdict is SourceVerdict.UNRATED
    assert url.summary == "Серая зона · зарегистрирован 2025-11-07 · регистратор NameCheap, Inc."
    known = c.parse(ioc("kaspersky.ru", IocType.DOMAIN), load("opentip", "domain_known"))
    assert known.verdict is SourceVerdict.BENIGN
    assert known.summary == (
        "Зелёная зона · information technologies, informationsecurity · "
        "зарегистрирован 1998-12-25 · регистратор RU-CENTER-RU"
    )
    assert c.parse(ioc(TF_SHA, IocType.SHA256), None).verdict is SourceVerdict.NOT_FOUND


def test_opentip_registration() -> None:
    """.ru has no RDAP: OpenTIP's record is the only one (dates are Moscow midnights)."""
    c = frozen(OpenTipConnector(api_key=KEY))
    known = c.parse(ioc("kaspersky.ru", IocType.DOMAIN), load("opentip", "domain_known"))
    assert known.details["registered"] == "1998-12-25"  # sent as 1998-12-24T21:00:00Z
    assert known.details["expires"] == "2026-12-31"
    assert known.details["registrar"] == "RU-CENTER-RU"
    assert known.details["nameservers"][0] == "ns1.kasperskylabs.net"
    assert known.details["domain_status"] == ["registered", "delegated", "verified"]
    assert known.tags == []
    expiring = frozen(OpenTipConnector(api_key=KEY), datetime(2026, 12, 20, tzinfo=UTC))
    assert expiring.parse(
        ioc("kaspersky.ru", IocType.DOMAIN), load("opentip", "domain_known")
    ).tags == ["expiring"]
    fresh = frozen(OpenTipConnector(api_key=KEY), datetime(2026, 3, 1, tzinfo=UTC))
    green = fresh.parse(ioc(TF_DOMAIN, IocType.DOMAIN), load("opentip", "domain_green"))
    assert green.tags == ["new-domain"] and green.details["registered"] == "2026-02-21"
    hashed = c.parse(ioc(EICAR, IocType.SHA256), load("opentip", "hash_red"))
    assert hashed.details["registered"] is None and hashed.details["nameservers"] == []
    assert "зарегистрирован" not in hashed.summary


def test_opentip_registration_odd_shapes() -> None:
    """Undocumented shapes are dropped instead of failing the card or splitting strings."""
    c = frozen(OpenTipConnector(api_key=KEY))
    data = {
        "Zone": "Grey",
        "DomainWhoIsInfo": {
            "Created": "not a date",
            "Registrar": "R01-RU",
            "NameServers": "ns1.example.ru",
            "DomainStatus": [None, "registered", 5],
        },
    }
    result = c.parse(ioc("example.ru", IocType.DOMAIN), data)
    assert result.verdict is SourceVerdict.UNRATED and result.summary == "Серая зона"
    assert result.details["registrar"] is None and result.details["registered"] is None
    assert result.details["nameservers"] == ["ns1.example.ru"]
    assert result.details["domain_status"] == ["registered"]
    data["DomainWhoIsInfo"] = ["unexpected"]
    assert c.parse(ioc("example.ru", IocType.DOMAIN), data).details["nameservers"] == []


def test_opentip_green_does_not_override_threatfox() -> None:
    """Real case: a fresh ClearFake domain is Green in OpenTIP and malicious in ThreatFox."""
    domain = ioc(TF_DOMAIN, IocType.DOMAIN)
    green = OpenTipConnector(api_key=KEY).parse(domain, load("opentip", "domain_green"))
    tf = ThreatFoxConnector(api_key=KEY).parse(domain, load("threatfox", "domain_ok"))
    assert green.verdict is SourceVerdict.BENIGN
    agg = aggregate(domain, [green, tf])
    assert agg.verdict is AggregateVerdict.MALICIOUS and agg.conflict


def test_opentip_synthetic_zones() -> None:
    c = OpenTipConnector(api_key=KEY)
    orange = c.parse(ioc("update-check.xyz", IocType.DOMAIN), load("opentip", "doc_domain_orange"))
    assert orange.verdict is SourceVerdict.SUSPICIOUS and orange.tags == ["untrusted"]
    assert [(r.value, r.verdict) for r in orange.related] == [
        ("185.244.25.11", SourceVerdict.MALICIOUS),
        ("8.8.8.8", SourceVerdict.BENIGN),
    ]
    yellow = c.parse(
        ioc("http://ads.example-cdn.net/x", IocType.URL), load("opentip", "doc_url_yellow")
    )
    assert yellow.tags == ["adware/riskware"] and yellow.details["categories"] == ["adware"]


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
        return_value=httpx.Response(404)  # what OpenTIP returns for an unknown object
    )
    c = OpenTipConnector(api_key=KEY, daily_limit=100)
    result = await c.lookup(ioc(MD5, IocType.MD5), client)
    assert result.verdict is SourceVerdict.NOT_FOUND
    request = route.calls.last.request
    assert request.headers["x-api-key"] == KEY and request.url.params["request"] == MD5
    assert c.cache_ttl_for(ioc(MD5, IocType.MD5)) == timedelta(hours=72)
    assert c.cache_ttl_for(ioc("x.ru", IocType.DOMAIN)) == timedelta(hours=24)
    # The real body is JSON served as text/plain.
    respx.get("https://opentip.kaspersky.com/api/v1/search/domain").mock(
        return_value=httpx.Response(
            200,
            text=json.dumps(load("opentip", "domain_known")),
            headers={"content-type": "text/plain; charset=utf-8"},
        )
    )
    known = await c.lookup(ioc("kaspersky.ru", IocType.DOMAIN), client)
    assert known.verdict is SourceVerdict.BENIGN
    respx.get("https://opentip.kaspersky.com/api/v1/search/ip").mock(
        return_value=httpx.Response(403)
    )
    denied = await c.lookup(ioc("8.8.8.8", IocType.IPV4), client)
    assert denied.details["error"] == "auth"


# --- OTX (recorded) ----------------------------------------------------------------------------


def test_otx_recorded() -> None:
    c = OtxConnector(api_key=KEY)
    eicar = c.parse(ioc(EICAR, IocType.SHA256), load("otx", "hash_eicar"))
    assert eicar.verdict is SourceVerdict.SUSPICIOUS  # medium trust: never malicious alone
    assert eicar.details["pulse_count"] == 50 and "Упоминается в 50 pulse(s)" in eicar.summary
    # Families are free text: top-5 by frequency become tags, "" and "Unknown" are dropped.
    assert len(eicar.tags) <= 5 + len(eicar.details["adversaries"])
    assert eicar.families == eicar.details["malware_families"]  # all of them, for ATT&CK
    assert "" not in eicar.tags and "Unknown" not in eicar.details["adversaries"]
    assert eicar.evidence_url == f"https://otx.alienvault.com/indicator/file/{EICAR}"
    # ATT&CK techniques from pulse authors (trimmed fixture: one pulse lists three).
    assert [(t.id, t.name) for t in eicar.techniques] == [
        ("T1027", "Obfuscated Files or Information"),
        ("T1056", "Input Capture"),
        ("T1090", "Proxy"),
    ]
    for name, value, kind in [
        ("domain_whitelisted", "google.com", IocType.DOMAIN),
        ("ip_whitelisted", "8.8.8.8", IocType.IPV4),
    ]:
        assert c.parse(ioc(value, kind), load("otx", name)).verdict is SourceVerdict.BENIGN
    # Fresh IOCs are not in any pulse yet: OTX answers 200 with pulse_info.count = 0.
    for name, value, kind in [
        ("ip", TF_IP, IocType.IPV4),
        ("domain", TF_DOMAIN, IocType.DOMAIN),
        ("url", TF_URL, IocType.URL),
        ("hash_unknown", UNKNOWN_SHA, IocType.SHA256),
    ]:
        assert c.parse(ioc(value, kind), load("otx", name)).verdict is SourceVerdict.NOT_FOUND
    assert c.parse(ioc("x.ru", IocType.DOMAIN), None).verdict is SourceVerdict.NOT_FOUND


def test_otx_techniques_most_frequent_first() -> None:
    def pulse(*ids: str) -> dict[str, Any]:
        return {"name": "p", "attack_ids": [{"id": i, "name": f"name {i}"} for i in ids]}

    data = {
        "pulse_info": {
            "count": 3,
            "pulses": [
                pulse("T1059.001", "T1105"),
                pulse("t1105", "T1105 ", "garbage", "T12"),  # case, spaces, junk ids
                {"name": "q", "attack_ids": ["T1000", None]},
            ],
        }
    }
    result = OtxConnector(api_key=KEY).parse(ioc("evil.ru", IocType.DOMAIN), data)
    assert [t.id for t in result.techniques] == ["T1105", "T1059.001"]


@respx.mock
async def test_otx_requests(client: httpx.AsyncClient) -> None:
    api = "https://otx.alienvault.com/api/v1/indicators"
    empty = httpx.Response(200, json=load("otx", "domain"))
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


TF_IP_SHODAN = "45.61.170.105"  # C2 from the acceptance set, tagged "c2" by Shodan


# --- Shodan InternetDB (recorded) ------------------------------------------------------------


def test_shodan_recorded() -> None:
    c = ShodanConnector()
    c2 = c.parse(ioc(TF_IP_SHODAN, IocType.IPV4), load("shodan", "ip_c2"))
    assert c2.verdict is SourceVerdict.SUSPICIOUS and c2.trust.value == "low"
    assert c2.summary.startswith("Shodan отмечает: c2 · порты 22, 80, 7443 · nginx 1.25.5")
    assert c2.cves == ["CVE-2025-23419"] and c2.tags == ["c2", "eol-product"]
    assert c2.evidence_url == f"https://www.shodan.io/host/{TF_IP_SHODAN}"
    # informational trust: a signal next to "unknown", never "malicious"
    agg = aggregate(c2.ioc, [c2])
    assert agg.verdict is AggregateVerdict.UNKNOWN and agg.suspicious_sources == ["shodan"]

    known = c.parse(ioc("8.8.8.8", IocType.IPV4), load("shodan", "ip_known"))
    assert known.verdict is SourceVerdict.UNRATED and known.summary == "порты 53, 443"
    assert [r.value for r in known.related] == ["demo-int.us1.dev.ridewithvia.com", "dns.google"]
    missing = c.parse(ioc("192.0.2.1", IocType.IPV4), load("shodan", "not_found"))
    assert missing.verdict is SourceVerdict.NOT_FOUND
    bare = c.parse(ioc("192.0.2.2", IocType.IPV4), {"ip": "192.0.2.2", "ports": [], "tags": []})
    assert bare.summary == "Хост известен Shodan, открытых портов нет"


def test_shodan_software_names() -> None:
    assert _software("cpe:/a:f5:nginx:1.25.5") == "nginx 1.25.5"
    assert _software("cpe:/o:canonical:ubuntu_linux") == "ubuntu linux"
    assert _software("garbage") == "garbage"


@respx.mock
async def test_shodan_requests(client: httpx.AsyncClient) -> None:
    route = respx.get("https://internetdb.shodan.io/192.0.2.1").mock(
        return_value=httpx.Response(404, json={"detail": "No information available"})
    )
    c = ShodanConnector()
    assert c.configured and not c.supports(ioc("evil.ru", IocType.DOMAIN))
    result = await c.lookup(ioc("192.0.2.1", IocType.IPV4), client)
    assert result.verdict is SourceVerdict.NOT_FOUND and route.called
    respx.get("https://internetdb.shodan.io/192.0.2.3").mock(return_value=httpx.Response(403))
    denied = await c.lookup(ioc("192.0.2.3", IocType.IPV4), client)
    assert denied.verdict is SourceVerdict.ERROR
