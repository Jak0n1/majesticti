import time

import pytest

from majesticti.core.extract import (
    MAX_INPUT_BYTES,
    InputTooLargeError,
    defang,
    extract,
    refang,
)
from majesticti.core.models import IocType, SkipReason


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("hxxp://evil[.]ru", "http://evil.ru"),
        ("HXXPS[:]//evil(.)ru", "https://evil.ru"),
        ("hxxp[://]evil[dot]ru", "http://evil.ru"),
        ("evil{.}ru", "evil.ru"),
        ("evil\\.ru", "evil.ru"),
        ("user[at]evil[.]ru", "user@evil.ru"),
        ("user (at) evil[.]ru", "user@evil.ru"),
        ("evil[.]ru[/]a", "evil.ru/a"),
        ("fxp://files[.]ru", "ftp://files.ru"),
        ("no defang here", "no defang here"),
    ],
)
def test_refang(raw: str, expected: str) -> None:
    assert refang(raw) == expected


def test_defang_roundtrip() -> None:
    url = "https://login.evil.ru/a"
    assert defang(url) == "hxxps://login[.]evil[.]ru/a"
    assert refang(defang(url)) == url


def test_results_follow_order_of_appearance() -> None:
    result = extract("c-site.ru then 8.8.4.4 then http://a-site.ru/x")
    assert [i.value for i in result.iocs] == ["c-site.ru", "8.8.4.4", "http://a-site.ru/x"]


def test_limit_moves_overflow_to_skipped() -> None:
    text = " ".join(f"host{i}.evil.ru" for i in range(5))
    result = extract(text, max_iocs=3)
    assert len(result.iocs) == 3
    assert [s.reason for s in result.skipped] == [SkipReason.LIMIT, SkipReason.LIMIT]
    assert result.skipped[0].value == "host3.evil.ru"


def test_duplicates_do_not_count_towards_limit() -> None:
    result = extract("a.evil.ru a.evil.ru A.EVIL.RU b.evil.ru", max_iocs=2)
    assert [i.value for i in result.iocs] == ["a.evil.ru", "b.evil.ru"]
    assert result.skipped == []


def test_input_size_limit() -> None:
    with pytest.raises(InputTooLargeError):
        extract("a" * (MAX_INPUT_BYTES + 1))


def test_empty_input() -> None:
    result = extract("")
    assert result.iocs == [] and result.skipped == []


def test_hash_types() -> None:
    result = extract(
        "d41d8cd98f00b204e9800998ecf8427e "
        "da39a3ee5e6b4b0d3255bfef95601890afd80709 "
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert [i.type for i in result.iocs] == [IocType.MD5, IocType.SHA1, IocType.SHA256]


def test_url_with_bad_port_is_ignored() -> None:
    assert extract("http://evil.ru:99999/x").iocs == []


def test_url_with_invalid_idn_host_is_ignored() -> None:
    assert extract("http://xn--a.ru/").iocs == []


@pytest.mark.perf
def test_extraction_performance_1mb() -> None:
    """TZ NF-P-2: extracting from 1 MB of text takes ≤ 1 s."""
    line = (
        "2026-10-15T12:30:45Z 10.1.2.3 GET http://update-check.xyz/p.bin DIRECT/185.244.25.11 "
        "sha256=ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa host evil.ru\n"
    )
    text = (line * (MAX_INPUT_BYTES // len(line)))[: MAX_INPUT_BYTES - 1]
    started = time.perf_counter()
    extract(text)
    assert time.perf_counter() - started < 1.0
