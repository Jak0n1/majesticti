"""URL hosts, Markdown export, history housekeeping."""

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_api import client_for, run_check

from majesticti.api.export import _enrichment, _md
from majesticti.core.extract import extract
from majesticti.core.models import (
    AttackTechnique,
    Ioc,
    IocType,
    SandboxReport,
    SkipReason,
    SourceResult,
    SourceVerdict,
)
from majesticti.db.engine import make_engine, make_sessionmaker, upgrade
from majesticti.db.repo import HistoryRepo, Sessions, SqlCache
from majesticti.maintenance import housekeeping, housekeeping_loop

# --- hosts of URLs ----------------------------------------------------------------------------


def test_url_hosts_follow_their_url() -> None:
    text = (
        "hxxps://evil[.]ru/a http://evil.ru/b https://1.2.3.4:8080/x "
        "http://10.0.0.1/y https://good.com/z good.com"
    )
    plain = extract(text)
    assert [i.value for i in plain.iocs] == [
        "https://evil.ru/a",
        "http://evil.ru/b",
        "https://1.2.3.4:8080/x",
        "https://good.com/z",
        "good.com",
    ]
    assert plain.from_url == {}
    result = extract(text, url_hosts=True)
    assert [(i.value, i.type) for i in result.iocs] == [
        ("https://evil.ru/a", IocType.URL),
        ("evil.ru", IocType.DOMAIN),  # right after its URL, once
        ("http://evil.ru/b", IocType.URL),
        ("https://1.2.3.4:8080/x", IocType.URL),
        ("1.2.3.4", IocType.IPV4),
        ("https://good.com/z", IocType.URL),
        ("good.com", IocType.DOMAIN),  # typed in by the user: not marked "from URL"
    ]
    assert result.from_url == {"evil.ru": "https://evil.ru/a", "1.2.3.4": "https://1.2.3.4:8080/x"}


def test_url_hosts_respect_rules_and_limit() -> None:
    private = extract("http://intranet.local/x https://[2001:db8::1]/y", url_hosts=True)
    assert private.from_url == {}  # non-public hosts are left out silently
    limited = extract("https://a.ru/1 https://b.ru/2", url_hosts=True, max_iocs=3)
    assert [i.value for i in limited.iocs] == ["https://a.ru/1", "a.ru", "https://b.ru/2"]
    assert [(s.value, s.reason) for s in limited.skipped] == [("b.ru", SkipReason.LIMIT)]


async def test_check_includes_url_hosts(tmp_path: Path) -> None:
    async with client_for(tmp_path) as api:
        created, _ = await run_check(api, input="payload hxxp://evil-c2[.]ru/gate.php")
        assert [i["value"] for i in created["iocs"]] == ["http://evil-c2.ru/gate.php", "evil-c2.ru"]
        state = (await api.get(created["status_url"])).json()
        assert state["from_url"] == {"evil-c2.ru": "http://evil-c2.ru/gate.php"}
        off, _ = await run_check(api, input="http://evil-c2.ru/gate.php", url_hosts=False)
        assert [i["value"] for i in off["iocs"]] == ["http://evil-c2.ru/gate.php"]
    async with client_for(tmp_path, check_url_hosts=False) as api:
        default_off, _ = await run_check(api, input="http://evil-c2.ru/gate.php")
        assert len(default_off["iocs"]) == 1
        forced, _ = await run_check(api, input="http://evil-c2.ru/gate.php", url_hosts=True)
        assert len(forced["iocs"]) == 2


# --- Markdown export --------------------------------------------------------------------------


def test_markdown_cells_are_escaped() -> None:
    assert _md("a | b\nc") == "a \\| b c"
    assert _md("[click](http://x) *bold* `code` <b>") == (
        "\\[click\\](http://x) \\*bold\\* \\`code\\` \\<b\\>"
    )
    assert _md(None) == ""


async def test_markdown_export(tmp_path: Path) -> None:
    async with client_for(tmp_path) as api:
        created, _ = await run_check(api, case_tag="INC|9")
        response = await api.get(f"{created['status_url']}/export", params={"format": "md"})
    assert response.headers["content-type"].startswith("text/markdown")
    assert response.headers["content-disposition"].endswith('.md"')
    md = response.text
    assert md.startswith("### Проверка индикаторов: 3")
    assert "дело INC\\|9" in md
    assert "**Итог:** вредоносных — 1, неизвестных с подозрительными сигналами — 2" in md
    assert "| `8[.]8[.]8[.]8` | ipv4 | 🔴 вредоносный | hi | med |" in md
    assert "**Детали**" in md and "  - hi: вредоносный — hi says malicious" in md
    assert "это не означает" in md


def test_markdown_enrichment_lines() -> None:
    ioc = Ioc(value="8.8.8.8", type=IocType.IPV4)
    now = datetime(2026, 10, 19, tzinfo=UTC)

    def result(**fields: object) -> SourceResult:
        return SourceResult(
            source="s", ioc=ioc, verdict=SourceVerdict.MALICIOUS, fetched_at=now, **fields
        )

    lines = _enrichment(
        [
            result(
                sandboxes=[
                    SandboxReport(
                        service="Tri|age", verdict=SourceVerdict.MALICIOUS, label="10/10"
                    ),
                    SandboxReport(
                        service="CAPE", verdict=SourceVerdict.UNRATED
                    ),  # no verdict: skip
                    SandboxReport(service="X", verdict=SourceVerdict.BENIGN, label="*clean*"),
                ],
                techniques=[AttackTechnique(id="T1056", name="Input Capture")],
            ),
            result(
                cves=["CVE-2025-1", "CVE-2025-1"], techniques=[AttackTechnique(id="T1056", name="")]
            ),
        ]
    )
    assert lines == [
        "  - Песочницы: Tri\\|age — вредоносный (10/10), X — чистый (\\*clean\\*)",
        "  - MITRE ATT&CK: T1056",
        "  - CVE: CVE-2025-1",
    ]
    assert _enrichment([result()]) == []


# --- housekeeping -----------------------------------------------------------------------------


@pytest.fixture
async def sessions(tmp_path: Path) -> AsyncIterator[Sessions]:
    url = f"sqlite+aiosqlite:///{tmp_path / 'hk.db'}"
    await upgrade(url)
    engine = make_engine(url)
    yield make_sessionmaker(engine)
    await engine.dispose()


async def test_housekeeping(sessions: Sessions) -> None:
    now = datetime(2026, 10, 18, 12, tzinfo=UTC)
    history = HistoryRepo(sessions)
    cache = SqlCache(sessions, clock=lambda: now)
    ioc = Ioc(value="8.8.8.8", type=IocType.IPV4)
    for check_id, age in (("old", 100), ("fresh", 10)):
        await history.create_check(
            check_id,
            created_at=now - timedelta(days=age),
            case_tag=None,
            input_hash="x",
            iocs=[ioc],
        )
    kept = await housekeeping(history, cache, history_days=0, clock=lambda: now)
    assert kept.checks == 0 and await history.count_checks() == 2
    done = await housekeeping(history, cache, history_days=90, clock=lambda: now)
    assert done.checks == 1 and await history.get_check("old") is None
    assert await history.get_check("fresh") is not None


async def test_housekeeping_loop_survives_errors() -> None:
    calls = 0

    class Broken:
        async def purge_older_than(self, cutoff: datetime) -> int:
            nonlocal calls
            calls += 1
            raise RuntimeError("database is locked")

    task = asyncio.create_task(
        housekeeping_loop(Broken(), None, history_days=1, interval=0.01)  # type: ignore[arg-type]
    )
    await asyncio.sleep(0.05)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert calls >= 2  # kept going after the failure
