"""CVE reference data: CISA KEV and FIRST EPSS in the local database (in the spirit of TZ §5.3).

Enriches the CVEs sources return (Shodan): is it exploited in the wild (KEV), how likely is
exploitation in the next 30 days (EPSS). Context for the analyst, never part of a verdict.

Refreshed at startup and then every few hours, from two places:
- files in MTI_REFERENCE_DIR — the offline bundle ships a snapshot there, and an administrator of a
  server without internet can drop newer files in;
- the internet, once a day, unless MTI_REFERENCE_UPDATE=false.
A feed is replaced only by a newer version of itself (each feed carries its own date).
"""

import asyncio
import gzip
import json
import logging
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

import httpx

from majesticti.core.cache import utcnow
from majesticti.db.repo import FeedState, ReferenceRepo

logger = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# Redirects to the dated file (epss_scores-YYYY-MM-DD.csv.gz).
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
DOWNLOAD_EVERY = timedelta(hours=20)
DOWNLOAD_TIMEOUT = 120.0
INTERVAL = 6 * 3600.0
MAX_BYTES = 64 * 1024 * 1024  # EPSS is ~3 MB gzipped, ~12 MB plain; anything far larger is wrong
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")

Rows = list[dict[str, object]]


class ReferenceDataError(Exception):
    """A feed file or download is not what it should be."""


def _unpack(data: bytes) -> str:
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    if len(data) > MAX_BYTES:
        raise ReferenceDataError("слишком большой файл")
    return data.decode("utf-8-sig")


def parse_kev(data: bytes) -> tuple[str, Rows]:
    try:
        doc = json.loads(_unpack(data))
        entries = doc["vulnerabilities"]
        version = str(doc.get("dateReleased") or doc["catalogVersion"])
    except (ValueError, KeyError, TypeError) as exc:
        raise ReferenceDataError(f"не каталог CISA KEV: {exc}") from exc
    rows: Rows = []
    for e in entries if isinstance(entries, list) else []:
        cve = str(e.get("cveID") or "").strip().upper()
        if not _CVE.fullmatch(cve):
            continue
        try:
            added: date | None = date.fromisoformat(str(e.get("dateAdded")))
        except ValueError:
            added = None
        rows.append(
            {
                "cve": cve,
                "date_added": added,
                "ransomware": str(e.get("knownRansomwareCampaignUse")).lower() == "known",
                "name": str(e.get("vulnerabilityName") or "")[:300] or None,
            }
        )
    if not rows:
        raise ReferenceDataError("в каталоге CISA KEV нет записей")
    return version, rows


def _epss_version(first_line: str) -> str:
    # "#model_version:v2026.06.15,score_date:2026-10-18T12:03:10Z"
    match = re.search(r"score_date:([0-9TZ:+\-.]+)", first_line)
    if not match:
        raise ReferenceDataError("в файле EPSS нет даты расчёта (score_date)")
    return match.group(1)


def parse_epss(data: bytes) -> tuple[str, Rows]:
    lines = _unpack(data).splitlines()
    if len(lines) < 3:
        raise ReferenceDataError("не файл FIRST EPSS")
    version = _epss_version(lines[0])
    rows: Rows = []
    for line in lines[2:]:  # comment, then "cve,epss,percentile"
        cve, _, rest = line.partition(",")
        epss, _, percentile = rest.partition(",")
        try:
            score, rank = float(epss), float(percentile)
        except ValueError:
            continue
        if _CVE.fullmatch(cve) and 0 <= score <= 1 and 0 <= rank <= 1:
            rows.append({"cve": cve, "epss": score, "percentile": rank})
    if not rows:
        raise ReferenceDataError("в файле EPSS нет оценок")
    return version, rows


def _peek_epss(path: Path) -> str:
    """The date of an EPSS file from its first line, without reading 390k rows."""
    with path.open("rb") as raw:
        packed = raw.read(2) == b"\x1f\x8b"
    if packed:
        with gzip.open(path, "rt", encoding="utf-8-sig") as f:
            return _epss_version(f.readline())
    with path.open(encoding="utf-8-sig") as f:
        return _epss_version(f.readline())


@dataclass(frozen=True)
class Feed:
    name: str
    url: str
    filename: str
    parse: Callable[[bytes], tuple[str, Rows]]
    peek: Callable[[Path], str]


FEEDS: Sequence[Feed] = (
    # 2 MB of JSON: parsing it whole is the cheap way to learn its date.
    Feed("kev", KEV_URL, "known_exploited_vulnerabilities.json", parse_kev,
         lambda path: parse_kev(path.read_bytes())[0]),
    Feed("epss", EPSS_URL, "epss_scores-current.csv.gz", parse_epss, _peek_epss),
)  # fmt: skip


def _newer(state: FeedState | None, version: str) -> bool:
    return state is None or version > state.version


async def _load(repo: ReferenceRepo, feed: Feed, data: bytes, origin: str) -> bool:
    version, rows = await asyncio.to_thread(feed.parse, data)
    state = (await repo.feeds()).get(feed.name)
    if not _newer(state, version):
        return False
    await repo.replace(feed.name, rows, version=version, origin=origin)
    logger.info("reference %s: %d rows, version %s (%s)", feed.name, len(rows), version, origin)
    return True


async def _from_file(repo: ReferenceRepo, feed: Feed, directory: Path) -> None:
    path = directory / feed.filename
    if not path.is_file():
        return
    try:
        version = await asyncio.to_thread(feed.peek, path)
        if _newer((await repo.feeds()).get(feed.name), version):
            await _load(repo, feed, await asyncio.to_thread(path.read_bytes), f"файл {path.name}")
    except (OSError, ReferenceDataError, EOFError, gzip.BadGzipFile) as exc:
        logger.warning("reference %s: cannot load %s: %s", feed.name, path, exc)


async def _download(repo: ReferenceRepo, feed: Feed, client: httpx.AsyncClient) -> None:
    try:
        response = await client.get(feed.url, follow_redirects=True, timeout=DOWNLOAD_TIMEOUT)
        response.raise_for_status()
        if not await _load(repo, feed, response.content, "скачан"):
            await repo.mark_checked(feed.name)
    except (httpx.HTTPError, ReferenceDataError, EOFError, gzip.BadGzipFile) as exc:
        # No internet on the server is normal: files in MTI_REFERENCE_DIR still work.
        logger.warning("reference %s: download failed: %s", feed.name, exc)


async def refresh(
    repo: ReferenceRepo,
    client: httpx.AsyncClient,
    *,
    directory: Path | None,
    download: bool,
    clock: Callable[[], datetime] = utcnow,
) -> None:
    for feed in FEEDS:
        if directory is not None:
            await _from_file(repo, feed, directory)
        state = (await repo.feeds()).get(feed.name)
        if download and (state is None or clock() - state.checked_at >= DOWNLOAD_EVERY):
            await _download(repo, feed, client)


async def reference_loop(
    repo: ReferenceRepo,
    client: httpx.AsyncClient,
    *,
    directory: Path | None,
    download: bool,
    interval: float = INTERVAL,
) -> None:
    while True:
        try:
            await refresh(repo, client, directory=directory, download=download)
        except Exception:  # reference data is optional: never take the app down
            logger.exception("reference refresh failed")
        await asyncio.sleep(interval)
