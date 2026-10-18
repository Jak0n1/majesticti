"""Shared base for abuse.ch APIs (URLhaus, MalwareBazaar, ThreatFox): one Auth-Key for all.

Verified with recorded responses: the Auth-Key header is accepted by all three APIs, and
"not found" is `no_results` (URLhaus), `no_result` (ThreatFox), `hash_not_found` (MalwareBazaar).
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
