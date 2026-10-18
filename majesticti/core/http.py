"""Outgoing HTTP: client factory, retries (TZ F-EN-7) and per-host rate limiting."""

import asyncio
import time
from collections import defaultdict
from typing import Any

import httpx

from majesticti import __version__

RETRY_STATUSES = frozenset({500, 502, 503, 504})
MAX_RETRIES = 2
BACKOFF_BASE = 0.5  # seconds: 0.5, 1.0


def build_client(*, timeout: float, proxy: str | None = None) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout),
        proxy=proxy,
        # No redirects by default: httpx strips only `Authorization` on a cross-origin
        # redirect, so a redirecting source would forward Auth-Key / X-OTX-API-KEY /
        # x-api-key to another host. Keyless sources (RDAP, crt.sh) opt in per request.
        follow_redirects=False,
        max_redirects=3,
        headers={"User-Agent": f"MajesticTI/{__version__}"},
    )


class HostRateLimiter:
    """Enforces a minimum interval between requests to the same host."""

    def __init__(self) -> None:
        self._locks: defaultdict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._last: dict[str, float] = {}

    async def wait(self, host: str, min_interval: float) -> None:
        async with self._locks[host]:
            last = self._last.get(host)
            if last is not None:
                delay = min_interval - (time.monotonic() - last)
                if delay > 0:
                    await asyncio.sleep(delay)
            self._last[host] = time.monotonic()


async def request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    limiter: HostRateLimiter | None = None,
    min_interval: float = 0.0,
    backoff: float = BACKOFF_BASE,
    **kwargs: Any,
) -> httpx.Response:
    """Send a request; retry network errors and 5xx, never 4xx. Raises on final failure."""
    host = httpx.URL(url).host
    for attempt in range(MAX_RETRIES + 1):
        if limiter is not None and min_interval > 0:
            await limiter.wait(host, min_interval)
        try:
            response = await client.request(method, url, **kwargs)
        except httpx.TransportError:
            if attempt == MAX_RETRIES:
                raise
        else:
            if response.status_code not in RETRY_STATUSES or attempt == MAX_RETRIES:
                response.raise_for_status()
                return response
        await asyncio.sleep(backoff * 2**attempt)
    raise AssertionError("unreachable")  # pragma: no cover
