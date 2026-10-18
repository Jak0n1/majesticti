import time

import httpx
import pytest
import respx

from majesticti.core.http import HostRateLimiter, build_client, request

URL = "https://api.source.test/v1/lookup"


@respx.mock
async def test_retries_5xx_then_succeeds() -> None:
    route = respx.get(URL).mock(side_effect=[httpx.Response(503), httpx.Response(200, json={})])
    async with httpx.AsyncClient() as client:
        response = await request(client, "GET", URL, backoff=0)
    assert response.status_code == 200 and route.call_count == 2


@respx.mock
async def test_does_not_retry_4xx() -> None:
    route = respx.get(URL).mock(return_value=httpx.Response(404))
    async with httpx.AsyncClient() as client:
        with pytest.raises(httpx.HTTPStatusError):
            await request(client, "GET", URL, backoff=0)
    assert route.call_count == 1


@respx.mock
async def test_gives_up_after_max_retries_on_5xx() -> None:
    route = respx.get(URL).mock(return_value=httpx.Response(502))
    async with httpx.AsyncClient() as client:
        with pytest.raises(httpx.HTTPStatusError):
            await request(client, "GET", URL, backoff=0)
    assert route.call_count == 3


@respx.mock
async def test_retries_network_errors_then_raises() -> None:
    route = respx.get(URL).mock(side_effect=httpx.ConnectError("refused"))
    async with httpx.AsyncClient() as client:
        with pytest.raises(httpx.ConnectError):
            await request(client, "GET", URL, backoff=0)
    assert route.call_count == 3


async def test_rate_limiter_spaces_requests_per_host() -> None:
    limiter = HostRateLimiter()
    started = time.monotonic()
    await limiter.wait("rdap.test", 0.05)
    await limiter.wait("other.test", 0.05)  # different host: no wait
    assert time.monotonic() - started < 0.04
    await limiter.wait("rdap.test", 0.05)
    assert time.monotonic() - started >= 0.045


@respx.mock
async def test_request_uses_limiter() -> None:
    respx.get(URL).mock(return_value=httpx.Response(200))
    limiter = HostRateLimiter()
    async with httpx.AsyncClient() as client:
        await request(client, "GET", URL, limiter=limiter, min_interval=0.01)
    assert "api.source.test" in limiter._last


async def test_build_client_defaults() -> None:
    async with build_client(timeout=5) as client:
        assert client.headers["User-Agent"].startswith("MajesticTI/")
        assert client.timeout.read == 5
        assert not client.follow_redirects  # keys must not follow a redirect (RDAP opts in)
