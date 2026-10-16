import httpx
import pytest
from fakes import FakeConnector, make_connector

from majesticti.config import Settings
from majesticti.connectors import build_connectors, discover
from majesticti.core.models import Ioc, IocType, SourceVerdict, Trust

IP = Ioc(value="8.8.8.8", type=IocType.IPV4)


def _status_error(code: int) -> httpx.HTTPStatusError:
    request = httpx.Request("GET", "https://src.test/")
    return httpx.HTTPStatusError(
        "x", request=request, response=httpx.Response(code, request=request)
    )


@pytest.mark.parametrize(
    ("exc", "verdict", "code"),
    [
        (httpx.ReadTimeout("slow"), SourceVerdict.ERROR, "timeout"),
        (httpx.ConnectError("refused"), SourceVerdict.ERROR, "network"),
        (_status_error(429), SourceVerdict.QUOTA_EXCEEDED, "http_429"),
        (_status_error(401), SourceVerdict.ERROR, "auth"),
        (_status_error(403), SourceVerdict.ERROR, "auth"),
        (_status_error(500), SourceVerdict.ERROR, "http_500"),
        (KeyError("data"), SourceVerdict.ERROR, "parse"),
    ],
)
async def test_lookup_never_raises(exc: BaseException, verdict: SourceVerdict, code: str) -> None:
    connector = make_connector("src", exc=exc, trust=Trust.HIGH)
    async with httpx.AsyncClient() as client:
        result = await connector.lookup(IP, client)
    assert result.verdict is verdict
    assert result.details["error"] == code
    assert result.source == "src" and result.trust is Trust.HIGH


async def test_lookup_success_sets_latency() -> None:
    connector = make_connector("src", verdict=SourceVerdict.MALICIOUS, delay=0.01)
    async with httpx.AsyncClient() as client:
        result = await connector.lookup(IP, client)
    assert result.verdict is SourceVerdict.MALICIOUS
    assert result.latency_ms >= 10


async def test_unsupported_type_is_not_queried() -> None:
    connector = make_connector("hashes-only", supported_types=frozenset({IocType.SHA256}))
    async with httpx.AsyncClient() as client:
        result = await connector.lookup(IP, client)
    assert result.verdict is SourceVerdict.UNSUPPORTED and connector.calls == 0


def test_configured_requires_key_only_when_declared() -> None:
    assert make_connector("free").configured
    assert not make_connector("keyed", key_setting="otx_key").configured
    assert make_connector("keyed", key_setting="otx_key", api_key="k").configured


def test_discover_returns_sorted_concrete_connectors() -> None:
    classes = discover()
    assert [c.name for c in classes] == sorted(c.name for c in classes)
    assert FakeConnector not in classes  # only modules inside majesticti.connectors


def test_build_connectors_uses_settings() -> None:
    keyed = type(make_connector("otx", key_setting="otx_key"))
    limited = type(make_connector("opentip", daily_limit_setting="opentip_daily_limit"))
    disabled = type(make_connector("crtsh"))
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        otx_key="otx-key-value",
        opentip_daily_limit=500,
        disabled_sources="crtsh",
    )
    built = {c.name: c for c in build_connectors(settings, [keyed, limited, disabled])}
    assert set(built) == {"otx", "opentip"}
    assert built["otx"].configured
    assert built["opentip"].daily_limit == 500
