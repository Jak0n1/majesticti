from pathlib import Path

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


@pytest.mark.parametrize("key", [None, "otx-key"])
def test_cli_serve_warns_without_env_file_and_keys(
    key: str | None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import uvicorn

    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: None)
    monkeypatch.chdir(tmp_path)  # no .env here
    for name in ("MTI_ABUSECH_KEY", "MTI_OPENTIP_KEY", "MTI_OTX_KEY"):
        monkeypatch.delenv(name, raising=False)
    if key:  # keys from the environment (Docker): nothing to warn about
        monkeypatch.setenv("MTI_OTX_KEY", key)
    assert main(["serve"]) == 0
    err = capsys.readouterr().err
    assert ("нет файла .env" in err) is (key is None)
    if key is None:
        assert str(tmp_path) in err
