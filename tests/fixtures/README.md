# Test fixtures

Responses of source APIs used by connector tests (`tests/test_connectors.py`).

| Prefix | Origin |
|---|---|
| *(none)* | **Recorded** from the live service (scripts/record_fixture.py or curl) — authoritative |
| `doc_` | **Written from public API documentation** — provisional; replace with recorded responses |

Status (2026-10-16):
- `crtsh/`, `rdap/` — recorded (no key needed).
- `urlhaus/`, `malwarebazaar/`, `threatfox/`, `opentip/`, `otx/` — `doc_` only, waiting for API keys.

To record: put keys into `.env`, then

    uv run python scripts/record_fixture.py opentip domain update-check.xyz domain_orange

The script scrubs your API keys from the saved file. Review it before committing anyway.
