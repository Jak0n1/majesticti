import pytest

from majesticti import __version__
from majesticti.cli import main


def test_version_is_set() -> None:
    assert __version__ != "0.0.0"


def test_cli_without_args_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "usage: mti" in capsys.readouterr().out


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_cli_serve_runs_uvicorn(monkeypatch: pytest.MonkeyPatch) -> None:
    import uvicorn

    calls: list[dict[str, object]] = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append({"app": app, **kw}))
    assert main(["serve", "--port", "9001"]) == 0
    assert calls[0]["app"] == "majesticti.api:create_app" and calls[0]["factory"] is True
    assert calls[0]["port"] == 9001 and calls[0]["host"] == "127.0.0.1"
