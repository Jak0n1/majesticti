"""Own IOC base: reports, the "reports" source, API and pages."""

from collections.abc import AsyncIterator
from datetime import date
from pathlib import Path

import httpx
import pytest
from test_api import client_for, run_check
from test_auth import PASSWORD, bearer

from majesticti.core.models import Ioc, IocType, SourceVerdict
from majesticti.db.engine import make_engine, make_sessionmaker, upgrade
from majesticti.db.repo import Sessions
from majesticti.reports import ReportError, ReportRepo, ReportsConnector, ReportVerdict

REPORT = """Кампания «Антивирус ФСБ».
C2: 2[.]59[.]183[.]215 и 31.172.75.46, внутренний 10.0.0.5
APK: 5c2cbb7cad7d8d4e6dc36c9a35a1c589
Загрузка: hxxps://evil-update[.]ru/apk/fsb.apk
"""
C2 = Ioc(value="2.59.183.215", type=IocType.IPV4)


@pytest.fixture
async def repo(tmp_path: Path) -> AsyncIterator[ReportRepo]:
    url = f"sqlite+aiosqlite:///{tmp_path / 'reports.db'}"
    await upgrade(url)
    engine = make_engine(url)
    sessions: Sessions = make_sessionmaker(engine)
    yield ReportRepo(sessions)
    await engine.dispose()


async def test_create_extracts_and_stores(repo: ReportRepo) -> None:
    created = await repo.create(
        title="  Android-шпион  ",
        text=REPORT,
        source="PT Fusion",
        url="https://fusion.example/report/1",
        published=date(2026, 10, 1),
    )
    report = created.report
    assert report.title == "Android-шпион" and report.verdict is ReportVerdict.MALICIOUS
    assert report.ioc_count == 4
    assert [s.value for s in created.skipped] == ["10.0.0.5"]
    detail = await repo.get(report.id)
    assert detail is not None
    assert {i.value for i in detail.iocs} == {
        "https://evil-update.ru/apk/fsb.apk",
        "2.59.183.215",
        "31.172.75.46",
        "5c2cbb7cad7d8d4e6dc36c9a35a1c589",
    }
    assert await repo.get(9999) is None


async def test_create_validates_input(repo: ReportRepo) -> None:
    with pytest.raises(ReportError, match="название"):
        await repo.create(title=" ", text=REPORT)
    with pytest.raises(ReportError, match="ни одного индикатора"):
        await repo.create(title="пусто", text="только текст и 192.168.1.1")
    with pytest.raises(ReportError, match="http"):
        await repo.create(title="x", text=REPORT, url="javascript:alert(1)")


async def test_search_and_matches(repo: ReportRepo) -> None:
    first = (await repo.create(title="Шпион", text=REPORT, source="PT Fusion")).report
    second = (
        await repo.create(
            title="Сканеры", text="2.59.183.215", verdict=ReportVerdict.SUSPICIOUS, source="Хантинг"
        )
    ).report
    assert [r.id for r in await repo.search()] == [second.id, first.id]  # newest first
    assert [r.id for r in await repo.search("шпион")] == [first.id]
    assert [r.id for r in await repo.search("fusion")] == [first.id]
    assert [r.id for r in await repo.search("2.59.183[.]215")] == [second.id, first.id]
    assert await repo.search("ничего такого") == []
    # malicious reports first, whatever their age
    assert [r.id for r in await repo.matches(C2)] == [first.id, second.id]
    assert await repo.count() == 2
    await repo.delete(first.id)
    assert [r.id for r in await repo.matches(C2)] == [second.id]
    assert await repo.get(first.id) is None


async def test_connector_verdicts(repo: ReportRepo) -> None:
    connector = ReportsConnector(repo)
    async with httpx.AsyncClient() as client:
        missing = await connector.lookup(C2, client)
        assert (
            missing.verdict is SourceVerdict.NOT_FOUND and missing.summary == "Нет в ваших отчётах"
        )

        await repo.create(title="Сканеры", text="2.59.183.215", verdict=ReportVerdict.SUSPICIOUS)
        suspicious = await connector.lookup(C2, client)
        assert suspicious.verdict is SourceVerdict.SUSPICIOUS

        for n in range(4):
            await repo.create(title=f"Отчёт {n}", text=REPORT, source="PT Fusion")
        hit = await connector.lookup(C2, client)
    assert hit.verdict is SourceVerdict.MALICIOUS and hit.trust.value == "high"
    assert (
        hit.summary.startswith("Найден в отчёте «Отчёт 3», PT Fusion")
        and "и ещё в 2" in hit.summary
    )
    assert len(hit.details["reports"]) == 5 and hit.tags == ["PT Fusion"]
    assert hit.evidence_url == f"/reports/{hit.details['reports'][0]['id']}"


async def test_connector_names_the_report_author(repo: ReportRepo) -> None:
    from majesticti.auth import AuthRepo

    user_id = await AuthRepo(repo._sessions).create_user("alice", PASSWORD)
    await repo.create(title="Шпион", text=REPORT, source="PT Fusion", user_id=user_id)
    async with httpx.AsyncClient() as client:
        hit = await ReportsConnector(repo).lookup(C2, client)
    assert hit.summary == "Найден в отчёте «Шпион», PT Fusion, добавил alice"
    assert hit.details["reports"][0]["author"] == "alice"


# --- through the API and the pages --------------------------------------------------------


async def test_reported_ioc_is_flagged_in_checks(tmp_path: Path) -> None:
    async with client_for(tmp_path, with_reports=True) as api:
        bad = await api.post("/api/v1/reports", json={"title": "x", "text": "ничего"})
        assert bad.status_code == 422 and "индикатора" in bad.json()["detail"]
        created = await api.post(
            "/api/v1/reports", json={"title": "Шпион", "text": REPORT, "source": "PT Fusion"}
        )
        assert created.status_code == 201 and created.json()["report"]["ioc_count"] == 4

        check, events = await run_check(api, input="проверь evil-update[.]ru и 2.59.183.215")
        results = [e["data"]["result"] for e in events if e["event"] == "result"]
        reports = {r["ioc"]["value"]: r for r in results if r["source"] == "reports"}
        assert reports["2.59.183.215"]["verdict"] == "malicious"
        assert reports["evil-update.ru"]["verdict"] == "not_found"  # only the URL is in it
        assert not reports["2.59.183.215"]["from_cache"]
        # the final aggregate (an event carries the aggregate known at that moment)
        state = (await api.get(check["status_url"])).json()
        final = {i["ioc"]["value"]: i["aggregate"] for i in state["iocs"]}
        assert final["2.59.183.215"]["malicious_sources"] == ["hi", "reports"]

        _, again = await run_check(api, input="2.59.183.215")
        rerun = [e["data"]["result"] for e in again if e["event"] == "result"]
        assert not next(r for r in rerun if r["source"] == "reports")["from_cache"]  # never cached

        history = (await api.get("/api/v1/ioc/2.59.183.215")).json()
        assert [r["title"] for r in history["reports"]] == ["Шпион"]
        sources = {s["name"] for s in (await api.get("/api/v1/sources")).json()}
        assert "reports" in sources
        listing = (await api.get("/api/v1/reports", params={"q": "шпион"})).json()
        assert [r["title"] for r in listing] == ["Шпион"]
        report_id = created.json()["report"]["id"]
        assert len((await api.get(f"/api/v1/reports/{report_id}")).json()["iocs"]) == 4
        assert (await api.delete(f"/api/v1/reports/{report_id}")).status_code == 204
        assert (await api.get(f"/api/v1/reports/{report_id}")).status_code == 404
        assert (await api.delete(f"/api/v1/reports/{report_id}")).status_code == 404


async def test_reports_source_can_be_disabled(tmp_path: Path) -> None:
    async with client_for(tmp_path, with_reports=True, disabled_sources="reports") as api:
        sources = {s["name"] for s in (await api.get("/api/v1/sources")).json()}
    assert "reports" not in sources


async def test_only_author_or_admin_deletes(tmp_path: Path) -> None:
    holder = client_for(tmp_path, with_reports=True, auth_enabled=True)
    async with holder as api:
        auth = holder.app.state.ctx.auth
        alice, bob = await bearer(auth, "alice"), await bearer(auth, "bob")
        admin_id = await auth.create_user("boss", PASSWORD, is_admin=True)
        boss = {"Authorization": f"Bearer {await auth.create_token(admin_id, 't')}"}
        created = await api.post(
            "/api/v1/reports", json={"title": "Шпион", "text": REPORT}, headers=alice
        )
        report = created.json()["report"]
        assert report["username"] == "alice"
        path = f"/api/v1/reports/{report['id']}"
        assert (await api.get(path, headers=bob)).status_code == 200  # the team sees it
        assert (await api.delete(path, headers=bob)).status_code == 403
        assert (await api.delete(path, headers=boss)).status_code == 204


async def test_report_pages(tmp_path: Path) -> None:
    async with client_for(tmp_path, with_reports=True) as api:
        empty = (await api.get("/reports")).text
        assert "Отчётов пока нет" in empty and 'id="report-form"' in empty
        title = "<img src=x onerror=alert(1)> Шпион"
        created = await api.post("/api/v1/reports", json={"title": title, "text": REPORT})
        report_id = created.json()["report"]["id"]
        listing = (await api.get("/reports")).text
        page = (await api.get(f"/reports/{report_id}")).text
        for html in (listing, page):
            assert "<img src=x" not in html and "&lt;img src=x onerror=alert(1)&gt;" in html
        assert "2[.]59[.]183[.]215" in page and "hxxps://evil-update[.]ru/apk/fsb[.]apk" in page
        assert page.count('<details class="ioc-group" open>') == 3
        assert "Удалить отчёт" in page
        assert "Ничего не найдено" in (await api.get("/reports", params={"q": "nope"})).text
        assert (await api.get("/reports/9999")).status_code == 404
        gone = await api.post(
            f"/reports/{report_id}/delete", headers={"Origin": "http://127.0.0.1:8000"}
        )
        assert gone.status_code == 303 and gone.headers["location"] == "/reports"
        assert (await api.get(f"/reports/{report_id}")).status_code == 404
