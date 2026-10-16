"""Record a real source response as a test fixture (TZ phase 4).

Usage:
    uv run python scripts/record_fixture.py <source> <ioc_type> <value> <name>

Example:
    uv run python scripts/record_fixture.py opentip domain update-check.xyz domain_orange

Reads API keys from .env, calls the connector's fetch(), scrubs every configured key from
the payload and writes tests/fixtures/<source>/<name>.json. Then it runs parse() on the
saved payload and prints the resulting verdict so you can compare it with expectations.
"""

import argparse
import asyncio
import json
import sys
from pathlib import Path

from majesticti.config import Settings
from majesticti.connectors import build_connectors
from majesticti.connectors.base import ApiConnector
from majesticti.core.http import build_client
from majesticti.core.models import Ioc, IocType
from majesticti.log import MASK

FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures"


def scrub(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        text = text.replace(secret, MASK)
    return text


async def record(source: str, ioc: Ioc, name: str) -> int:
    settings = Settings()
    connectors = {c.name: c for c in build_connectors(settings)}
    connector = connectors.get(source)
    if not isinstance(connector, ApiConnector):
        print(f"unknown source {source!r}; available: {', '.join(sorted(connectors))}")
        return 2
    if not connector.configured:
        print(f"{source}: API key is not set in .env ({connector.key_setting})")
        return 2

    async with build_client(timeout=30, proxy=settings.proxy) as client:
        payload = await connector.fetch(ioc, client)

    text = scrub(json.dumps(payload, ensure_ascii=False, indent=1), settings.secret_values())
    path = FIXTURES / source / f"{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + "\n", encoding="utf-8")
    print(f"saved {path.relative_to(FIXTURES.parent.parent)}")

    result = connector.parse(ioc, json.loads(text))
    print(f"parse() → {result.verdict.value}: {result.summary}")
    if result.tags:
        print(f"tags: {', '.join(result.tags)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Record a source response as a test fixture")
    parser.add_argument("source")
    parser.add_argument("ioc_type", choices=[t.value for t in IocType])
    parser.add_argument("value")
    parser.add_argument("name", help="fixture file name without extension")
    args = parser.parse_args()
    ioc = Ioc(value=args.value.strip().lower(), type=IocType(args.ioc_type))
    return asyncio.run(record(args.source, ioc, args.name))


if __name__ == "__main__":
    sys.exit(main())
