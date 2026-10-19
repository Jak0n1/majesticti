"""CVE reference data: CISA KEV and FIRST EPSS (majesticti/reference.py)."""

import gzip
import logging
import shutil
from collections.abc import AsyncIterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import respx
from fakes import make_connector
from test_api import client_for

from majesticti.core.models import IocType, SourceVerdict
from majesticti.db.engine import make_engine, make_sessionmaker, upgrade
from majesticti.db.repo import ReferenceRepo
from majesticti.reference import (
    EPSS_URL,
    KEV_URL,
    ReferenceDataError,
    parse_epss,
    parse_kev,
    refresh,
)

FIXTURES = Path(__file__).parent / "fixtures" / "reference"
KEV_FILE = "known_exploited_vulnerabilities.json"
EPSS_FILE = "epss_scores-current.csv.gz"
NOW = datetime(2026, 10, 19, 12, tzinfo=UTC)


def kev_bytes(**override: object) -> bytes:
    import json

    doc = json.loads((FIXTURES / KEV_FILE).read_text(encoding="utf-8"))
    doc.update(override)
    return json.dumps(doc).encode()


def epss_bytes(score_date: str = "2026-10-18T12:03:10Z", gz: bool = True) -> bytes:
    lines = gzip.decompress((FIXTURES / EPSS_FILE).read_bytes()).decode().splitlines()
    lines[0] = f"#model_version:v2026.06.15,score_date:{score_date}"
    data = ("\n".join(lines) + "\n").encode()
    return gzip.compress(data) if gz else data


# --- parsing (recorded feeds, trimmed) --------------------------------------------------------


def test_parse_kev() -> None:
    version, rows = parse_kev((FIXTURES / KEV_FILE).read_bytes())
    assert version == "2026-10-16T17:15:48.8752Z"
    by_cve = {r["cve"]: r for r in rows}
    assert by_cve["CVE-2024-3400"]["ransomware"] is True
    assert by_cve["CVE-2024-3400"]["date_added"] == date(2024, 4, 12)
    assert by_cve["CVE-2026-102764"]["ransomware"] is False  # "Unknown"
    assert "PAN-OS" in str(by_cve["CVE-2024-3400"]["name"])
    for bad in (b"[]", b"{}", b"not json", b'{"vulnerabilities": [], "catalogVersion": "x"}'):
        with pytest.raises(ReferenceDataError):
            parse_kev(bad)


def test_parse_epss() -> None:
    version, rows = parse_epss((FIXTURES / EPSS_FILE).read_bytes())
    assert version == "2026-10-18T12:03:10Z"
    assert {r["cve"]: r["epss"] for r in rows}["CVE-2025-23419"] == 0.02795
    assert parse_epss(epss_bytes(gz=False))[1] == rows  # a plain CSV works too
    junk = b"#model_version:v1,score_date:2026-10-18\ncve,epss,percentile\nCVE-1,x,y\nfoo\n"
    for bad in (b"", b"a\nb", junk, b"#no date\ncve,epss,percentile\nCVE-2024-1,0.1,0.2\n"):
        with pytest.raises(ReferenceDataError):
            parse_epss(bad)


# --- repository ----------------------------------------------------------------------------------


@pytest.fixture
async def repo(tmp_path: Path) -> AsyncIterator[ReferenceRepo]:
    url = f"sqlite+aiosqlite:///{tmp_path / 'ref.db'}"
    await upgrade(url)
    engine = make_engine(url)
    yield ReferenceRepo(make_sessionmaker(engine), clock=lambda: NOW)
    await engine.dispose()


async def test_repo_replace_and_lookup(repo: ReferenceRepo) -> None:
    _, kev = parse_kev((FIXTURES / KEV_FILE).read_bytes())
    _, epss = parse_epss((FIXTURES / EPSS_FILE).read_bytes())
    await repo.replace("kev", kev, version="v1", origin="test")
    await repo.replace("epss", epss, version="v1", origin="test")
    info = await repo.lookup(["CVE-2024-3400", "CVE-2025-23419", "CVE-1999-0001"])
    assert set(info) == {"CVE-2024-3400", "CVE-2025-23419"}  # unknown CVEs are absent
    pan = info["CVE-2024-3400"]
    assert pan.kev and pan.kev_ransomware and pan.epss == 0.99999 and pan.epss_percentile == 1.0
    nginx = info["CVE-2025-23419"]
    assert not nginx.kev and nginx.kev_added is None and nginx.epss == 0.02795
    # A replacement drops what the new version no longer lists.
    await repo.replace("kev", kev[:1], version="v2", origin="test")
    feeds = await repo.feeds()
    assert feeds["kev"].rows == 1 and feeds["kev"].version == "v2"
    assert await repo.lookup([]) == {}


# --- refresh: files and downloads ----------------------------------------------------------------


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    path = tmp_path / "reference"
    path.mkdir()
    return path


async def _refresh(
    repo: ReferenceRepo, folder: Path | None, *, download: bool, now: datetime = NOW
) -> None:
    async with httpx.AsyncClient() as client:
        await refresh(repo, client, directory=folder, download=download, clock=lambda: now)


async def test_refresh_from_files(repo: ReferenceRepo, folder: Path) -> None:
    shutil.copy(FIXTURES / KEV_FILE, folder / KEV_FILE)
    shutil.copy(FIXTURES / EPSS_FILE, folder / EPSS_FILE)
    await _refresh(repo, folder, download=False)
    feeds = await repo.feeds()
    assert feeds["kev"].origin == f"файл {KEV_FILE}" and feeds["kev"].rows == 3
    assert feeds["epss"].version == "2026-10-18T12:03:10Z" and feeds["epss"].rows == 4

    # An older file never replaces newer data; a newer one does.
    (folder / EPSS_FILE).write_bytes(epss_bytes("2026-10-01T00:00:00Z"))
    await _refresh(repo, folder, download=False)
    assert (await repo.feeds())["epss"].version == "2026-10-18T12:03:10Z"
    (folder / EPSS_FILE).write_bytes(epss_bytes("2026-10-25T00:00:00Z"))
    await _refresh(repo, folder, download=False)
    assert (await repo.feeds())["epss"].version == "2026-10-25T00:00:00Z"


async def test_refresh_survives_bad_files(
    repo: ReferenceRepo, folder: Path, caplog: pytest.LogCaptureFixture
) -> None:
    (folder / KEV_FILE).write_text("<html>proxy error</html>")
    (folder / EPSS_FILE).write_bytes(b"\x1f\x8b broken gzip")
    with caplog.at_level(logging.WARNING):
        await _refresh(repo, folder, download=False)
    assert await repo.feeds() == {}
    assert caplog.text.count("cannot load") == 2
    await _refresh(repo, None, download=False)  # no folder, no download: nothing to do


@respx.mock
async def test_refresh_downloads_once_a_day(repo: ReferenceRepo) -> None:
    kev = respx.get(KEV_URL).mock(return_value=httpx.Response(200, content=kev_bytes()))
    # EPSS answers with a redirect to the dated file.
    dated = "https://epss.empiricalsecurity.com/epss_scores-2026-10-18.csv.gz"
    respx.get(EPSS_URL).mock(return_value=httpx.Response(302, headers={"location": dated}))
    epss = respx.get(dated).mock(return_value=httpx.Response(200, content=epss_bytes()))

    await _refresh(repo, None, download=True)
    feeds = await repo.feeds()
    assert feeds["kev"].origin == "скачан" and feeds["epss"].rows == 4
    assert kev.call_count == 1 and epss.call_count == 1

    await _refresh(repo, None, download=True, now=NOW + timedelta(hours=6))  # too soon
    assert kev.call_count == 1

    # Next day: the same version only moves checked_at, nothing is reloaded.
    later = NOW + timedelta(days=1)
    repo._clock = lambda: later
    await _refresh(repo, None, download=True, now=later)
    feeds = await repo.feeds()
    assert (
        kev.call_count == 2 and feeds["kev"].checked_at == later and feeds["kev"].loaded_at == NOW
    )


@respx.mock
async def test_refresh_without_internet(
    repo: ReferenceRepo, folder: Path, caplog: pytest.LogCaptureFixture
) -> None:
    respx.get(KEV_URL).mock(side_effect=httpx.ConnectError("reset by peer"))
    respx.get(EPSS_URL).mock(return_value=httpx.Response(503))
    shutil.copy(FIXTURES / KEV_FILE, folder / KEV_FILE)
    with caplog.at_level(logging.WARNING):
        await _refresh(repo, folder, download=True)
    feeds = await repo.feeds()
    assert set(feeds) == {"kev"}  # the file still works; the failures are only logged
    assert caplog.text.count("download failed") == 1  # KEV was fresh from the file: not fetched


# --- API: CVE metrics next to a check ------------------------------------------------------------


async def test_check_state_carries_cve_info(tmp_path: Path) -> None:
    shodan = make_connector(
        "shodan", verdict=SourceVerdict.UNRATED, supported_types=frozenset({IocType.IPV4})
    )

    async def query(ioc, client):  # type: ignore[no-untyped-def]
        return shodan.result(ioc, SourceVerdict.UNRATED, cves=["CVE-2024-3400", "CVE-2000-0001"])

    shodan.query = query  # type: ignore[method-assign]
    folder = tmp_path / "reference"
    folder.mkdir()
    shutil.copy(FIXTURES / KEV_FILE, folder / KEV_FILE)
    async with client_for(tmp_path, [shodan], reference_dir=folder) as api:
        for _ in range(50):  # the loader runs in the background at startup
            feeds = (await api.get("/api/v1/reference")).json()
            if feeds:
                break
            import asyncio

            await asyncio.sleep(0.05)
        assert [f["name"] for f in feeds] == ["kev"] and feeds[0]["rows"] == 3
        created = await api.post("/api/v1/check", json={"input": "8.8.8.8"})
        await api.get(created.json()["stream_url"])
        state = (await api.get(created.json()["status_url"])).json()
        md = (await api.get(f"{created.json()['status_url']}/export", params={"format": "md"})).text
    assert list(state["cve_info"]) == ["CVE-2024-3400"]  # unknown CVEs are absent
    assert state["cve_info"]["CVE-2024-3400"]["kev_ransomware"] is True
    assert "CVE-2024-3400 (KEV, вымогатели)" in md


def test_epss_text() -> None:
    from majesticti.api.export import epss_text

    assert [epss_text(x) for x in (0.99999, 0.86, 0.02795, 0.02, 0.0004)] == [
        "100%",
        "86%",
        "2,8%",
        "2,0%",
        "<0,1%",
    ]
