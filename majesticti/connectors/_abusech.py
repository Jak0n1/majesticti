"""Shared base for abuse.ch APIs (URLhaus, MalwareBazaar, ThreatFox): one Auth-Key for all.

⚠ Written from the public API documentation; verify with recorded responses
(scripts/record_fixture.py) once a key is available.
"""

from typing import ClassVar

from majesticti.connectors.base import ApiConnector
from majesticti.core.models import Trust


class AbuseChConnector(ApiConnector):
    key_setting = "abusech_key"
    trust = Trust.HIGH  # curated, analyst-reviewed feeds
    # query_status values meaning "nothing known about this IOC"
    not_found_statuses: ClassVar[frozenset[str]] = frozenset(
        {"no_results", "no_result", "hash_not_found"}
    )

    def _headers(self) -> dict[str, str]:
        return {"Auth-Key": self._api_key or ""}
