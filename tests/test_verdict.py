from datetime import UTC, datetime
from pathlib import Path

import pytest

from majesticti.core.allowlist import Allowlist
from majesticti.core.models import (
    AggregateVerdict,
    Ioc,
    IocType,
    RelatedObject,
    SourceResult,
    SourceVerdict,
    Trust,
)
from majesticti.core.verdict import aggregate

DOMAIN = Ioc(value="login.evil.ru", type=IocType.DOMAIN)


def result(
    source: str, verdict: SourceVerdict, trust: Trust = Trust.HIGH, ioc: Ioc = DOMAIN
) -> SourceResult:
    return SourceResult(
        source=source, ioc=ioc, verdict=verdict, trust=trust, fetched_at=datetime.now(UTC)
    )


def test_no_results_is_unknown_not_benign() -> None:
    agg = aggregate(DOMAIN, [])
    assert agg.verdict is AggregateVerdict.UNKNOWN


def test_not_found_everywhere_is_unknown() -> None:
    agg = aggregate(
        DOMAIN, [result("a", SourceVerdict.NOT_FOUND), result("b", SourceVerdict.NOT_FOUND)]
    )
    assert agg.verdict is AggregateVerdict.UNKNOWN
    assert not agg.conflict


def test_high_trust_malicious_wins() -> None:
    agg = aggregate(
        DOMAIN, [result("urlhaus", SourceVerdict.MALICIOUS), result("otx", SourceVerdict.NOT_FOUND)]
    )
    assert agg.verdict is AggregateVerdict.MALICIOUS
    assert agg.malicious_sources == ["urlhaus"]


def test_medium_trust_malicious_is_only_a_suspicious_signal() -> None:
    agg = aggregate(DOMAIN, [result("otx", SourceVerdict.MALICIOUS, Trust.MEDIUM)])
    assert agg.verdict is AggregateVerdict.UNKNOWN
    assert agg.suspicious_sources == ["otx"]


def test_suspicious_keeps_unknown_with_signal() -> None:
    agg = aggregate(
        DOMAIN,
        [result("opentip", SourceVerdict.SUSPICIOUS), result("crtsh", SourceVerdict.UNRATED)],
    )
    assert agg.verdict is AggregateVerdict.UNKNOWN
    assert agg.suspicious_sources == ["opentip"]


def test_source_benign_alone_is_not_aggregate_benign() -> None:
    agg = aggregate(DOMAIN, [result("opentip", SourceVerdict.BENIGN)])
    assert agg.verdict is AggregateVerdict.UNKNOWN


def test_conflict_between_sources() -> None:
    agg = aggregate(
        DOMAIN,
        [result("urlhaus", SourceVerdict.MALICIOUS), result("opentip", SourceVerdict.BENIGN)],
    )
    assert agg.verdict is AggregateVerdict.MALICIOUS
    assert agg.conflict


def test_allowlisted_is_benign() -> None:
    allow = Allowlist.model_validate({"domains": ["evil.ru"]})
    agg = aggregate(DOMAIN, [result("a", SourceVerdict.NOT_FOUND)], allow)
    assert agg.verdict is AggregateVerdict.BENIGN
    assert agg.allowlisted


def test_allowlisted_but_malicious_is_malicious_with_conflict() -> None:
    allow = Allowlist.model_validate({"domains": ["evil.ru"]})
    agg = aggregate(DOMAIN, [result("urlhaus", SourceVerdict.MALICIOUS)], allow)
    assert agg.verdict is AggregateVerdict.MALICIOUS
    assert agg.conflict


def test_related_objects_do_not_affect_verdict() -> None:
    r = result("opentip", SourceVerdict.UNRATED)
    r.related.append(RelatedObject(value="1.2.3.4", kind="ip", verdict=SourceVerdict.MALICIOUS))
    assert aggregate(DOMAIN, [r]).verdict is AggregateVerdict.UNKNOWN


def test_results_for_other_iocs_are_ignored() -> None:
    other = Ioc(value="8.8.8.8", type=IocType.IPV4)
    agg = aggregate(DOMAIN, [result("urlhaus", SourceVerdict.MALICIOUS, ioc=other)])
    assert agg.verdict is AggregateVerdict.UNKNOWN


@pytest.mark.parametrize(
    ("ioc", "expected"),
    [
        (Ioc(value="corp.ru", type=IocType.DOMAIN), True),
        (Ioc(value="mail.corp.ru", type=IocType.DOMAIN), True),
        (Ioc(value="notcorp.ru", type=IocType.DOMAIN), False),
        (Ioc(value="https://vpn.corp.ru/login", type=IocType.URL), True),
        (Ioc(value="http://203.0.113.7/x", type=IocType.URL), True),
        (Ioc(value="203.0.113.200", type=IocType.IPV4), True),
        (Ioc(value="198.51.100.1", type=IocType.IPV4), False),
        (Ioc(value="2001:db8::1", type=IocType.IPV6), False),
        (Ioc(value="d41d8cd98f00b204e9800998ecf8427e", type=IocType.MD5), True),
    ],
)
def test_allowlist_matching(ioc: Ioc, expected: bool) -> None:
    allow = Allowlist.model_validate(
        {
            "domains": ["Corp.RU."],
            "networks": ["203.0.113.0/24"],
            "hashes": ["D41D8CD98F00B204E9800998ECF8427E"],
        }
    )
    assert allow.contains(ioc) is expected


def test_allowlist_from_yaml(tmp_path: Path) -> None:
    path = tmp_path / "allow.yaml"
    path.write_text("domains: [corp.ru]\nnetworks: ['10.0.0.0/8']\n", encoding="utf-8")
    allow = Allowlist.from_yaml(path)
    assert allow.contains(Ioc(value="corp.ru", type=IocType.DOMAIN))
    assert allow.hashes == frozenset()


def test_empty_allowlist_yaml(tmp_path: Path) -> None:
    path = tmp_path / "allow.yaml"
    path.write_text("", encoding="utf-8")
    assert Allowlist.from_yaml(path).domains == frozenset()
