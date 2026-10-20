"""MITRE ATT&CK reference data: parsing, lookup, the check state and the Navigator layer."""

import asyncio
import json
import shutil
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
import respx
from fakes import make_connector
from test_api import client_for

from majesticti.attack import (
    ATTACK_FILE,
    attack_view,
    family_key,
    family_names,
    parse_attack,
    peek_attack,
)
from majesticti.core.models import (
    AttackTechnique,
    Ioc,
    IocType,
    SandboxReport,
    SourceResult,
    SourceVerdict,
)
from majesticti.db.engine import make_engine, make_sessionmaker, upgrade
from majesticti.db.repo import ReferenceRepo
from majesticti.reference import ATTACK_URL, ReferenceDataError, _parse_attack, refresh

FIXTURE = Path(__file__).parent / "fixtures" / "reference" / ATTACK_FILE
NOW = datetime(2026, 10, 20, 12, tzinfo=UTC)
VERSION = "2026-10-13 v20.0"


def result(source: str = "x", **fields: object) -> SourceResult:
    ioc = Ioc(value="a" * 64, type=IocType.SHA256)
    return SourceResult(
        source=source, ioc=ioc, verdict=SourceVerdict.MALICIOUS, fetched_at=NOW, **fields
    )  # type: ignore[arg-type]


# --- names ---------------------------------------------------------------------------------------


def test_family_key() -> None:
    assert {
        family_key(n) for n in ("AgentTesla", "Agent Tesla", "win.agent_tesla", " agent-tesla ")
    } == {"agenttesla"}
    assert family_key("elf.mirai") == "mirai" and family_key("LockBit 3.0") == "lockbit30"
    assert family_key("___") == ""


def test_family_names_from_results_and_sandboxes() -> None:
    results = [
        result(families=["AgentTesla", " "]),
        result(
            sandboxes=[
                SandboxReport(service="Triage", verdict=SourceVerdict.MALICIOUS, family="formbook"),
                SandboxReport(service="CAPE", verdict=SourceVerdict.MALICIOUS),
            ],
            families=["AgentTesla"],
        ),
    ]
    assert family_names(results) == ["AgentTesla", "formbook"]


# --- parsing (trimmed real ATT&CK v20: 5 families, a revoked one, a deprecated technique) --------


def test_parse_attack() -> None:
    version, rows = parse_attack(FIXTURE.read_text(encoding="utf-8"))
    assert version == VERSION
    by_key = {r["key"]: r for r in rows}
    tactics = [r for r in rows if r["kind"] == "tactic"]
    assert len(tactics) == 15 and tactics[0]["key"] == "tactic:reconnaissance"
    assert by_key["tactic:credential-access"]["data"] == {"id": "TA0006", "position": 8}
    assert by_key["technique:T1056"]["data"] == {"tactics": ["collection", "credential-access"]}
    assert "technique:T1153" not in by_key  # deprecated
    tesla = by_key["software:S0331"]
    assert tesla["name"] == "Agent Tesla" and len(tesla["data"]["techniques"]) == 37  # type: ignore[index]
    assert not any(r["name"] == "Darkmoon" for r in rows)  # revoked
    names = {r["key"]: r["data"]["software"] for r in rows if r["kind"] == "name"}  # type: ignore[index]
    assert names["name:agenttesla"] == "S0331"
    assert names["name:formbook"] == "S1207"  # an alias of XLoader
    assert names["name:lockbit"] == "S1202"  # the newest version: LockBit 3.0
    assert names["name:lockbit20"] == "S1199"
    assert names["name:heodo"] == names["name:geodo"] == "S0367"  # abuse.ch's name for Emotet


def test_parse_attack_rejects_other_files() -> None:
    for bad in (b"not json", b"{}", b'{"objects": []}', b'{"objects": [1, 2]}', b"\xff\xfe"):
        with pytest.raises(ReferenceDataError):
            _parse_attack(bad)
    doc = json.loads(FIXTURE.read_text(encoding="utf-8"))
    doc["objects"] = [o for o in doc["objects"] if o["type"] != "attack-pattern"]
    with pytest.raises(ReferenceDataError, match="нет техник"):
        _parse_attack(json.dumps(doc).encode())


def test_peek_attack(tmp_path: Path) -> None:
    assert peek_attack(FIXTURE) == VERSION
    compact = tmp_path / ATTACK_FILE
    compact.write_text(json.dumps(json.loads(FIXTURE.read_text(encoding="utf-8"))))
    assert peek_attack(compact) == VERSION  # one line: the header is still at the top
    doc = json.loads(FIXTURE.read_text(encoding="utf-8"))
    doc["objects"].append(doc["objects"].pop(0))  # the collection is last: read it all
    compact.write_text(json.dumps(doc))
    assert peek_attack(compact) is None


# --- repository and refresh ----------------------------------------------------------------------


@pytest.fixture
async def repo(tmp_path: Path) -> AsyncIterator[ReferenceRepo]:
    url = f"sqlite+aiosqlite:///{tmp_path / 'ref.db'}"
    await upgrade(url)
    engine = make_engine(url)
    yield ReferenceRepo(make_sessionmaker(engine), clock=lambda: NOW)
    await engine.dispose()


@respx.mock
async def test_refresh_loads_attack_from_file_only(repo: ReferenceRepo, tmp_path: Path) -> None:
    folder = tmp_path / "reference"
    folder.mkdir()
    route = respx.get(ATTACK_URL).mock(return_value=httpx.Response(500))
    respx.route().mock(return_value=httpx.Response(503))  # KEV and EPSS: no internet
    async with httpx.AsyncClient() as client:
        await refresh(repo, client, directory=folder, download=True, clock=lambda: NOW)
        assert "attack" not in await repo.feeds()
        assert await repo.attack(["AgentTesla"], []) is None  # not loaded yet
        shutil.copy(FIXTURE, folder / ATTACK_FILE)
        await refresh(repo, client, directory=folder, download=True, clock=lambda: NOW)
    assert not route.called  # ATT&CK is never downloaded
    feed = (await repo.feeds())["attack"]
    assert feed.version == VERSION and feed.origin == f"файл {ATTACK_FILE}"


async def test_repo_attack_lookup(repo: ReferenceRepo) -> None:
    version, rows = parse_attack(FIXTURE.read_text(encoding="utf-8"))
    await repo.replace("attack", rows, version=version, origin="test")
    info = await repo.attack(
        ["AgentTesla", "win.agent_tesla", "formbook", "Mirai", "constructor"], ["T1056", "T9999"]
    )
    assert info is not None and info.version == VERSION
    assert [t.shortname for t in info.tactics][:3] == [
        "reconnaissance",
        "resource-development",
        "initial-access",
    ]
    assert set(info.families) == {"AgentTesla", "win.agent_tesla", "formbook"}  # no Mirai in ATT&CK
    assert info.families["formbook"].name == "XLoader"
    assert info.families["formbook"].aliases == ["Formbook"]
    tesla = info.families["AgentTesla"]
    assert tesla.id == "S0331" and len(tesla.techniques) == 37
    assert set(tesla.techniques) <= set(info.techniques)
    assert info.techniques["T1056"].tactics == ["collection", "credential-access"]
    assert "T9999" not in info.techniques  # an id ATT&CK does not know
    empty = await repo.attack([], [])
    assert empty is not None and empty.families == {} and empty.techniques == {}


async def test_attack_view(repo: ReferenceRepo) -> None:
    version, rows = parse_attack(FIXTURE.read_text(encoding="utf-8"))
    await repo.replace("attack", rows, version=version, origin="test")
    results = [
        result(families=["AgentTesla"]),
        result(families=["Agent Tesla"], techniques=[AttackTechnique(id="T1056", name="Input")]),
    ]
    info = await repo.attack(family_names(results), ["T1056"])
    families, observed, profile = attack_view(results, info)
    assert [f.name for f in families] == ["Agent Tesla"]  # two spellings, one family
    assert observed == ["T1056"] and len(profile) == 37
    assert attack_view(results, None) == ([], ["T1056"], [])


# --- API: the check state, Markdown and the Navigator layer --------------------------------------


async def test_check_with_attack(tmp_path: Path) -> None:
    bazaar = make_connector(
        "malwarebazaar",
        verdict=SourceVerdict.MALICIOUS,
        supported_types=frozenset({IocType.SHA256}),
    )
    otx = make_connector(
        "otx", verdict=SourceVerdict.SUSPICIOUS, supported_types=frozenset({IocType.SHA256})
    )

    async def bazaar_query(ioc, client):  # type: ignore[no-untyped-def]
        return bazaar.result(
            ioc, SourceVerdict.MALICIOUS, summary="AgentTesla", families=["AgentTesla"]
        )

    async def otx_query(ioc, client):  # type: ignore[no-untyped-def]
        techniques = [AttackTechnique(id="T1027", name="Obfuscated Files or Information")]
        return otx.result(ioc, SourceVerdict.SUSPICIOUS, techniques=techniques)

    bazaar.query = bazaar_query  # type: ignore[method-assign]
    otx.query = otx_query  # type: ignore[method-assign]
    folder = tmp_path / "reference"
    folder.mkdir()
    shutil.copy(FIXTURE, folder / ATTACK_FILE)
    sha = "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa"
    async with client_for(tmp_path, [bazaar, otx], reference_dir=folder) as api:
        for _ in range(100):  # the loader runs in the background at startup
            if any(f["name"] == "attack" for f in (await api.get("/api/v1/reference")).json()):
                break
            await asyncio.sleep(0.05)
        created = (await api.post("/api/v1/check", json={"input": f"{sha} 8.8.8.8"})).json()
        await api.get(created["stream_url"])
        base = created["status_url"]
        state = (await api.get(base)).json()
        md = (await api.get(f"{base}/export", params={"format": "md"})).text
        layer = (await api.get(f"{base}/navigator", params={"ioc": sha})).json()
        whole = await api.get(f"{base}/navigator")
        missing = await api.get(
            f"{base}/navigator", params={"ioc": "84c82835a5d21bbcf75a61706d8ab549"}
        )
        bare = await api.get(f"{base}/navigator", params={"ioc": "8.8.8.8"})
        settings_page = (await api.get("/settings")).text

    attack = state["attack"]
    assert attack["version"] == VERSION and attack["families"]["AgentTesla"]["id"] == "S0331"
    assert attack["techniques"]["T1027"]["name"] == "Obfuscated Files or Information"
    assert "Семейство по MITRE ATT&CK: Agent Tesla (S0331), техник: 37 — " in md
    assert "Credential Access" in md and "профиль семейства" in md

    assert layer["versions"]["attack"] == "20" and layer["versions"]["layer"] == "4.5"
    assert layer["domain"] == "enterprise-attack"
    assert layer["name"] == f"MajesticTI: {sha}"
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert len(by_id) == 37  # T1027 is one of Agent Tesla's too
    assert by_id["T1027"]["color"] == "#e8590c" and by_id["T1027"]["score"] == 2
    assert "Agent Tesla (S0331)" in by_id["T1027"]["comment"]
    assert "источник связывает" in by_id["T1027"]["comment"]
    other = next(t for t in by_id.values() if t["techniqueID"] != "T1027")
    assert other["color"] == "#ffc078" and other["comment"] == "Agent Tesla (S0331)"
    assert {"name": "Семейства", "value": "Agent Tesla (S0331)"} in layer["metadata"]

    assert whole.status_code == 200 and "проверка" in whole.json()["name"]
    assert 'filename="majesticti-' in whole.headers["content-disposition"]
    assert missing.status_code == 404 and bare.status_code == 404  # unknown IOC / no techniques
    assert "MITRE ATT&amp;CK Enterprise" in settings_page and "v20.0 от 2026-10-13" in settings_page
