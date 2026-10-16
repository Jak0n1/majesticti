"""Aggregate verdict (TZ §4.3).

Rules, in plain words:
- `malicious` — at least one HIGH-trust source says malicious.
- `benign`    — the IOC is on the user's allowlist and nobody says malicious.
- `unknown`   — everything else. Absence from all sources is `unknown`, never `benign`.

A source-level `benign` (e.g. a "clean" zone) does not make the aggregate `benign` on its
own; it only feeds conflict detection. There is no averaged numeric score by design
(TZ F-VD-6): the UI shows each source's raw verdict next to the aggregate.
Related objects (TZ F-VD-10) are never considered here.
"""

from collections.abc import Iterable

from majesticti.core.allowlist import Allowlist
from majesticti.core.models import (
    AggregateResult,
    AggregateVerdict,
    Ioc,
    SourceResult,
    SourceVerdict,
    Trust,
)


def aggregate(
    ioc: Ioc, results: Iterable[SourceResult], allowlist: Allowlist | None = None
) -> AggregateResult:
    results = [r for r in results if r.ioc == ioc]
    allowlisted = allowlist is not None and allowlist.contains(ioc)

    malicious = [
        r.source for r in results if r.verdict is SourceVerdict.MALICIOUS and r.trust is Trust.HIGH
    ]
    suspicious = [
        r.source
        for r in results
        if r.verdict is SourceVerdict.SUSPICIOUS
        or (r.verdict is SourceVerdict.MALICIOUS and r.trust is not Trust.HIGH)
    ]
    any_bad = any(r.verdict is SourceVerdict.MALICIOUS for r in results)
    any_good = allowlisted or any(r.verdict is SourceVerdict.BENIGN for r in results)

    if malicious:
        verdict = AggregateVerdict.MALICIOUS
    elif allowlisted:
        verdict = AggregateVerdict.BENIGN
    else:
        verdict = AggregateVerdict.UNKNOWN

    return AggregateResult(
        ioc=ioc,
        verdict=verdict,
        conflict=any_bad and any_good,
        allowlisted=allowlisted,
        malicious_sources=sorted(malicious),
        suspicious_sources=sorted(suspicious),
    )
