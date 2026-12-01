"""Docs stay in sync with the code: every setting, API endpoint, CLI command and source is
documented. Fails in CI when something is added to the code but not to the docs."""

import json
import re
from pathlib import Path

import pytest

from majesticti.api.routes import public_router, router
from majesticti.cli import main
from majesticti.config import Settings
from majesticti.connectors import discover
from majesticti.core.models import AggregateVerdict
from majesticti.web.routes import router as web_router

ROOT = Path(__file__).resolve().parent.parent


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


@pytest.mark.parametrize("doc", [".env.example", "README.md"])
def test_every_setting_is_documented(doc: str) -> None:
    text = read(doc)
    names = [f"MTI_{name.upper()}" for name in Settings.model_fields]
    missing = [name for name in names if name not in text]
    assert missing == [], f"{doc} does not mention {missing}"


def test_every_api_endpoint_is_documented() -> None:
    text = read("docs/api.md")
    missing = []
    for route in [*router.routes, *public_router.routes]:
        path = getattr(route, "path", "")
        # docs write {id} / {value} / {tag} for path parameters
        documented = re.sub(r"\{(\w+?)(?:_id)?(?::path)?\}", r"{\1}", path)
        documented = documented.replace("{check}", "{id}").replace("{report}", "{id}")
        if documented not in text:
            missing.append(path)
    assert missing == [], f"docs/api.md does not mention {missing}"


def test_every_user_command_is_documented(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["user", "--help"])
    commands = re.search(r"\{([a-z,]+)\}", capsys.readouterr().out)
    assert commands is not None
    text = read("docs/deploy.md") + read("README.md")
    # On the server the bundle's `majesticti user …` runs `mti user …` in the container.
    missing = [
        c
        for c in commands.group(1).split(",")
        if f"mti user {c}" not in text and f"majesticti user {c}" not in text
    ]
    assert missing == [], f"deploy docs do not show `majesticti user {missing}`"


def test_every_server_tool_command_is_documented() -> None:
    # The dispatch in packaging/majesticti: `\tcommand) …` lines inside main().
    tool = read("packaging/majesticti")
    dispatch = tool[tool.index("\nmain() {") :]
    commands = re.findall(r"^\t\t([a-z][a-z-]*)\)", dispatch, flags=re.M)
    assert "status" in commands and "update" in commands
    text = read("docs/deploy.md")
    missing = [c for c in commands if f"majesticti {c}" not in text]
    assert missing == [], f"docs/deploy.md does not show `majesticti {missing}`"


def test_every_source_is_documented() -> None:
    text = read("docs/sources.md")
    names = [cls.name for cls in discover()] + ["reports"]
    missing = [name for name in names if f"`{name}`" not in text]
    assert missing == [], f"docs/sources.md does not list {missing}"


def test_n8n_workflow_calls_existing_endpoints() -> None:
    # docs/integrations.md ships an n8n workflow: it breaks silently if the API it calls moves.
    workflow = json.loads(read("docs/n8n/mattermost-ioc.json"))
    nodes = {node["name"]: node for node in workflow["nodes"]}
    outputs = [out for c in workflow["connections"].values() for out in c["main"]]
    targets = {t["node"] for out in outputs for t in out}
    assert targets <= set(nodes), targets - set(nodes)
    assert set(workflow["connections"]) <= set(nodes), set(workflow["connections"]) - set(nodes)

    routes = {(m, r.path) for r in router.routes for m in getattr(r, "methods", ())}
    calls = set()
    for node in nodes.values():
        url = node["parameters"].get("url", "")
        if "/api/v1/" in url:
            # ={{ portal_url }}/api/v1/check/{{ …check_id }} → /api/v1/check/{check_id}
            path = re.sub(r"\{\{.*?\}\}", "{check_id}", url[url.index("/api/v1/") :])
            calls.add((node["parameters"]["method"], path))
    assert calls == {("POST", "/api/v1/check"), ("GET", "/api/v1/check/{check_id}")}
    assert calls <= routes

    # The chat message links to the web page of the check and ranks verdicts itself: both
    # must follow the portal (web route; AggregateVerdict + the "signals" rule of app.js).
    message = nodes["Сообщение"]["parameters"]["jsCode"]
    assert "/check/${started.check_id}" in message
    assert "/check/{check_id}" in {r.path for r in web_router.routes}
    rank = re.search(r"const RANK = \{([^}]*)\}", message)
    assert rank is not None
    ranked = set(re.findall(r"(\w+):", rank.group(1)))
    assert {v.value for v in AggregateVerdict} <= ranked, ranked

    # Indicators and source answers pass through every run: n8n must store none of them.
    settings = workflow["settings"]
    assert settings["saveDataSuccessExecution"] == "none"
    assert settings["saveDataErrorExecution"] == "none"
