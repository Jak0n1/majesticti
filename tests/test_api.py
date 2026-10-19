"""REST API tests: the real app (lifespan, migrations, SQLite) with fake connectors."""

import asyncio
import csv
import io
import json
from collections.abc import AsyncGenerator, AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fakes import FakeConnector, make_connector

from majesticti.api import create_app
from majesticti.api.export import _cell
from majesticti.api.runs import RunRegistry
from majesticti.config import Settings
from majesticti.connectors.base import Connector
from majesticti.core.extract import extract
from majesticti.core.models import IocType, SourceVerdict, Trust
from majesticti.core.verdict import aggregate
from majesticti.service import CheckEvent, PreparedCheck

TEXT = "C2 evil-c2.ru и 8.8.8.8, хэш d41d8cd98f00b204e9800998ecf8427e, внутренний 10.0.0.1"
IP_ONLY = frozenset({IocType.IPV4})


def settings(tmp_path: Path, **kw: Any) -> Settings:
    """Auth is off unless a test turns it on: these tests are about checks, not logins
    (tests/test_auth.py covers accounts). Reference data is never downloaded in tests."""
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'api.db'}",
        **{"auth_enabled": False, "reference_update": False, "reference_dir": None, **kw},
    )


def default_connectors() -> list[Connector]:
    return [
        # high trust, IPs only → 8.8.8.8 becomes malicious
        make_connector(
            "hi", verdict=SourceVerdict.MALICIOUS, trust=Trust.HIGH, supported_types=IP_ONLY
        ),
        make_connector("med", verdict=SourceVerdict.SUSPICIOUS),  # every type
        make_connector("keyed", key_setting="otx_key"),  # no key → skipped by orchestrator
    ]


@pytest.fixture
async def api(tmp_path: Path) -> AsyncIterator[httpx.AsyncClient]:
    async with client_for(tmp_path) as c:
        yield c


class client_for:  # noqa: N801 — used like a function
    """App + lifespan + ASGI client, so a test can build one with custom settings."""

    def __init__(
        self,
        tmp_path: Path,
        connectors: list[Connector] | None = None,
        *,
        with_reports: bool = False,
        **kw: Any,
    ):
        self.app = create_app(
            settings(tmp_path, **kw),
            connectors=default_connectors() if connectors is None else connectors,
            with_reports=with_reports,
        )

    async def __aenter__(self) -> httpx.AsyncClient:
        self._lifespan = self.app.router.lifespan_context(self.app)
        await self._lifespan.__aenter__()
        self._client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://127.0.0.1:8000"
        )
        return self._client

    async def __aexit__(self, *exc: object) -> None:
        await self._client.aclose()
        await self._lifespan.__aexit__(None, None, None)


def sse(body: str) -> list[dict[str, Any]]:
    events = []
    for block in body.strip().split("\n\n"):
        event: dict[str, Any] = {}
        for line in block.splitlines():
            if line.startswith(":"):
                continue
            key, _, value = line.partition(": ")
            event[key] = json.loads(value) if key == "data" else value
        if event:
            events.append(event)
    return events


async def run_check(api: httpx.AsyncClient, **body: Any) -> tuple[dict[str, Any], list[dict]]:
    created = await api.post("/api/v1/check", json={"input": TEXT, **body})
    assert created.status_code == 201, created.text
    stream = await api.get(created.json()["stream_url"])
    return created.json(), sse(stream.text)


# --- basics -----------------------------------------------------------------------------


async def test_health_and_openapi(api: httpx.AsyncClient) -> None:
    health = await api.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok" and health.json()["database"] == "ok"
    assert (await api.get("/openapi.json")).status_code == 404  # off unless MTI_API_DOCS


async def test_extract(api: httpx.AsyncClient) -> None:
    body = (await api.post("/api/v1/extract", json={"input": TEXT})).json()
    assert [i["value"] for i in body["iocs"]] == [
        "evil-c2.ru",
        "8.8.8.8",
        "d41d8cd98f00b204e9800998ecf8427e",
    ]
    assert body["skipped"] == [{"value": "10.0.0.1", "type": "ipv4", "reason": "non_public_ip"}]
    too_big = await api.post("/api/v1/extract", json={"input": "a" * 1_100_000})
    assert too_big.status_code == 413


# --- check lifecycle --------------------------------------------------------------------


async def test_check_streams_every_answer_then_done(api: httpx.AsyncClient) -> None:
    created, events = await run_check(api, case_tag="INC-1")
    # hi: 1 IP; med: 3 IOCs; keyed: not configured
    assert created["expected"] == 4
    assert created["skipped"][0]["reason"] == "non_public_ip"
    results = [e for e in events if e["event"] == "result"]
    assert len(results) == 4
    assert [e["id"] for e in results] == ["0", "1", "2", "3"]
    assert events[-1] == {
        "event": "done",
        "data": {"check_id": created["check_id"], "status": "done"},
    }
    ip_events = [e["data"] for e in results if e["data"]["result"]["ioc"]["value"] == "8.8.8.8"]
    assert ip_events[-1]["aggregate"]["verdict"] == "malicious"

    state = (await api.get(created["status_url"])).json()
    assert state["status"] == "done" and state["received"] == 4
    assert state["case_tag"] == "INC-1" and state["private"] is False
    by_value = {i["ioc"]["value"]: i for i in state["iocs"]}
    assert by_value["8.8.8.8"]["aggregate"]["verdict"] == "malicious"
    assert [r["source"] for r in by_value["8.8.8.8"]["results"]] == ["hi", "med"]
    assert by_value["evil-c2.ru"]["aggregate"]["verdict"] == "unknown"
    assert by_value["evil-c2.ru"]["aggregate"]["suspicious_sources"] == ["med"]
    assert by_value["evil-c2.ru"]["defanged"] == "evil-c2[.]ru"


async def test_late_subscriber_replays_and_resumes(api: httpx.AsyncClient) -> None:
    created, first = await run_check(api)
    again = sse((await api.get(created["stream_url"])).text)
    assert [e.get("id") for e in again] == [e.get("id") for e in first]
    resumed = sse((await api.get(created["stream_url"], headers={"Last-Event-ID": "2"})).text)
    assert [e.get("id") for e in resumed] == ["3", None]  # only the rest, then done


async def test_sources_filter_and_validation(api: httpx.AsyncClient) -> None:
    created, events = await run_check(api, sources=["hi"])
    assert created["expected"] == 1
    assert {e["data"]["result"]["source"] for e in events if e["event"] == "result"} == {"hi"}
    for bad in (["nope"], ["keyed"]):  # unknown / no key
        response = await api.post("/api/v1/check", json={"input": TEXT, "sources": bad})
        assert response.status_code == 422 and bad[0] in response.json()["detail"]


async def test_unknown_check_is_404(api: httpx.AsyncClient) -> None:
    for path in ("", "/stream", "/export"):
        assert (await api.get(f"/api/v1/check/nope{path}")).status_code == 404


async def test_check_without_iocs_finishes_at_once(api: httpx.AsyncClient) -> None:
    created = (await api.post("/api/v1/check", json={"input": "ничего тут нет"})).json()
    assert created["expected"] == 0 and created["iocs"] == []
    events = sse((await api.get(created["stream_url"])).text)
    assert [e["event"] for e in events] == ["done"]


# --- history and privacy ----------------------------------------------------------------


async def test_stored_check_survives_memory_eviction(tmp_path: Path) -> None:
    holder = client_for(tmp_path)
    async with holder as api:
        created, _ = await run_check(api, case_tag="INC-7")
        live = (await api.get(created["status_url"])).json()
        holder.app.state.ctx.registry._runs.clear()  # as after a restart / retention
        stored = (await api.get(created["status_url"])).json()
        assert stored["status"] == "done" and stored["skipped"] == []
        assert [(i["ioc"], i["aggregate"]) for i in stored["iocs"]] == [
            (i["ioc"], i["aggregate"]) for i in live["iocs"]
        ]
        replay = sse((await api.get(created["stream_url"])).text)
        assert len(replay) == 5 and replay[-1]["event"] == "done"
        cases = (await api.get("/api/v1/cases/INC-7")).json()
        assert [c["id"] for c in cases] == [created["check_id"]]


async def test_private_check_is_viewable_but_not_stored(tmp_path: Path) -> None:
    holder = client_for(tmp_path)
    async with holder as api:
        created, events = await run_check(api, private=True, case_tag="SECRET")
        assert events[-1]["data"]["status"] == "done"
        state = (await api.get(created["status_url"])).json()
        assert state["private"] is True and state["received"] == 4
        assert (await api.get("/api/v1/cases/SECRET")).json() == []
        ioc = (await api.get("/api/v1/ioc/8.8.8.8")).json()
        assert ioc["sightings"] == [] and ioc["cached"] == []  # no trace, cache included
        assert await holder.app.state.ctx.history.count_checks() == 0
        holder.app.state.ctx.registry._runs.clear()
        assert (await api.get(created["status_url"])).status_code == 404


async def test_history_disabled_stores_nothing(tmp_path: Path) -> None:
    holder = client_for(tmp_path, history_enabled=False)
    async with holder as api:
        await run_check(api)
        assert await holder.app.state.ctx.history.count_checks() == 0


async def test_ioc_history_and_cache(api: httpx.AsyncClient) -> None:
    created, _ = await run_check(api, case_tag="INC-2")
    body = (await api.get("/api/v1/ioc/8.8.8.8")).json()
    assert body["ioc"] == {"value": "8.8.8.8", "type": "ipv4"}
    assert [s["check_id"] for s in body["sightings"]] == [created["check_id"]]
    assert body["sightings"][0]["aggregate"] == "malicious"
    assert sorted(r["source"] for r in body["cached"]) == ["hi", "med"]
    assert all(r["from_cache"] for r in body["cached"])
    # values are normalized like any input: defanged, upper-case, URL in the path
    assert (await api.get("/api/v1/ioc/8[.]8[.]8[.]8")).json()["ioc"]["value"] == "8.8.8.8"
    url = (await api.get("/api/v1/ioc/hxxp://Evil-C2[.]ru/a")).json()
    assert url["ioc"] == {"value": "http://evil-c2.ru/a", "type": "url"}
    assert url["sightings"] == []
    private = await api.get("/api/v1/ioc/10.0.0.1")
    assert private.status_code == 422 and "non_public_ip" in private.json()["detail"]
    assert (await api.get("/api/v1/ioc/hello")).status_code == 422


async def test_second_check_uses_cache(api: httpx.AsyncClient) -> None:
    await run_check(api)
    _, events = await run_check(api)
    assert all(e["data"]["result"]["from_cache"] for e in events if e["event"] == "result")
    _, fresh = await run_check(api, no_cache=True)
    assert not any(e["data"]["result"]["from_cache"] for e in fresh if e["event"] == "result")


# --- export -----------------------------------------------------------------------------


async def test_export_csv_and_json(api: httpx.AsyncClient) -> None:
    created, _ = await run_check(api)
    response = await api.get(f"{created['status_url']}/export")
    assert response.headers["content-type"].startswith("text/csv")
    assert response.headers["content-disposition"].endswith('.csv"')
    assert response.text.startswith("﻿")
    rows = list(csv.reader(io.StringIO(response.text.lstrip("﻿")), delimiter=";"))
    assert rows[0][:4] == ["ioc", "ioc_defanged", "type", "verdict"]
    assert rows[0][7:] == ["hi", "med"]
    ip_row = next(r for r in rows if r[0] == "8.8.8.8")
    assert ip_row[3] == "malicious" and ip_row[5] == "hi"
    assert ip_row[7] == "malicious: hi says malicious"

    as_json = await api.get(f"{created['status_url']}/export", params={"format": "json"})
    data = as_json.json()
    assert data["id"] == created["check_id"] and len(data["iocs"]) == 3
    assert "raw" not in data["iocs"][0]["results"][0]
    bad = await api.get(f"{created['status_url']}/export", params={"format": "xlsx"})
    assert bad.status_code == 422


def test_csv_cells_cannot_become_formulas() -> None:
    assert _cell('=HYPERLINK("http://x")') == '\'=HYPERLINK("http://x")'
    assert _cell("+1") == "'+1" and _cell("@cmd") == "'@cmd" and _cell("-1") == "'-1"
    assert _cell("malicious: ok") == "malicious: ok" and _cell(None) == ""


# --- sources ----------------------------------------------------------------------------


async def test_sources_status(tmp_path: Path) -> None:
    async with client_for(tmp_path, disabled_sources="crtsh") as api:
        await run_check(api)
        sources = {s["name"]: s for s in (await api.get("/api/v1/sources")).json()}
    assert sources["hi"]["configured"] and sources["hi"]["trust"] == "high"
    assert sources["hi"]["supported_types"] == ["ipv4"]
    assert sources["keyed"]["key_required"] and not sources["keyed"]["configured"]
    assert sources["crtsh"]["disabled"] and sources["crtsh"]["configured"]
    assert sources["hi"]["used_today"] == 0  # no daily limit → not counted


async def test_sources_never_expose_keys(tmp_path: Path) -> None:
    keyed = make_connector("keyed", key_setting="otx_key", api_key="secret-key-123")
    async with client_for(tmp_path, connectors=[keyed]) as api:
        text = (await api.get("/api/v1/sources")).text
    assert "secret-key-123" not in text and json.loads(text)[0]["configured"]


# --- run registry -----------------------------------------------------------------------


def prepared(check_id: str = "c1") -> PreparedCheck:
    return PreparedCheck(
        id=check_id,
        created_at=datetime.now(UTC),
        case_tag=None,
        private=True,
        extraction=extract("8.8.8.8"),
        persisted=False,
    )


async def events(
    n: int, *, delay: float = 0, fail: bool = False
) -> AsyncGenerator[CheckEvent, None]:
    ioc = extract("8.8.8.8").iocs[0]
    connector = FakeConnector()
    for _ in range(n):
        await asyncio.sleep(delay)
        result = connector.result(ioc, SourceVerdict.NOT_FOUND)
        yield CheckEvent(check_id="c1", result=result, aggregate=aggregate(ioc, [result]))
    if fail:
        raise RuntimeError("database is gone")


async def test_registry_follow_live_and_failure() -> None:
    registry = RunRegistry()
    run = registry.start(prepared(), events(3, delay=0.01), expected=3)
    early = [e async for e in run.follow()]  # subscribed before anything arrived
    assert len(early) == 3 and run.done and not run.failed
    broken = registry.start(prepared("c2"), events(1, fail=True), expected=2)
    assert len([e async for e in broken.follow()]) == 1
    assert broken.done and broken.failed


async def test_registry_eviction_and_close() -> None:
    now = datetime(2026, 10, 18, 12, tzinfo=UTC)
    clock = [now]
    registry = RunRegistry(retention=timedelta(hours=1), max_runs=2, clock=lambda: clock[0])
    first = registry.start(prepared("a"), events(1), expected=1)
    await first.task  # type: ignore[misc]
    clock[0] = now + timedelta(hours=2)
    slow = registry.start(prepared("b"), events(1, delay=10), expected=1)
    assert registry.get("a") is None  # past retention
    registry.start(prepared("c"), events(1, delay=10), expected=1)
    assert registry.get("b") is slow  # running runs are never evicted
    await registry.aclose()
    assert slow.task is not None and slow.task.cancelled()
