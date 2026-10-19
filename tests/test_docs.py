"""Docs stay in sync with the code: every setting, API endpoint, CLI command and source is
documented. Fails in CI when something is added to the code but not to the docs."""

import re
from pathlib import Path

import pytest

from majesticti.api.routes import public_router, router
from majesticti.cli import main
from majesticti.config import Settings
from majesticti.connectors import discover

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
