# Test fixtures

Responses of source APIs used by connector tests (`tests/test_connectors.py`).

| Prefix | Origin |
|---|---|
| *(none)* | **Recorded** from the live service (scripts/record_fixture.py or curl) — authoritative |
| `doc_` | **Written from public API documentation** — provisional; replace with recorded responses |

Status (2026-10-18): every source has recorded responses. Remaining `doc_` files cover cases
not seen live yet:
- `opentip/doc_domain_orange.json`, `opentip/doc_url_yellow.json` — Orange/Yellow zones and
  related-object lists (the free token returned none);
- `threatfox/doc_search_ioc_ok.json` — partial matches and low confidence for the matching rules.

`otx/hash_eicar.json` is trimmed: the original listed 50 pulses (264 KB). It keeps
`pulse_info.count = 50`, the first 5 pulses, and shortened `description`, `references`,
`attack_ids` and `tags`.

`malwarebazaar/sha256_sandboxes.json` (Formbook, 11 vendors) and `sha256_valleyrat.json` (a
signed sample most sandboxes call clean) were picked from `get_recent` (2026-10-19) for the
variety of their `vendor_intel` entries.

To record: put keys into `.env`, then

    uv run python scripts/record_fixture.py opentip domain update-check.xyz domain_orange

The script scrubs your API keys from the saved file. Review it before committing anyway.
