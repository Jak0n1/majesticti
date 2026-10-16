import json
import logging

import pytest

from majesticti.config import Settings
from majesticti.log import MASK, JsonFormatter, SecretMaskingFilter, setup_logging

OTX = "otx-secret-0123456789abcdef"


def test_settings_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MTI_OTX_KEY", OTX)
    monkeypatch.setenv("MTI_ABUSECH_KEY", "")
    monkeypatch.setenv("MTI_OPENTIP_DAILY_LIMIT", "2000")
    monkeypatch.setenv("MTI_DISABLED_SOURCES", "CRTSH, rdap ,")
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.otx_key is not None and settings.otx_key.get_secret_value() == OTX
    assert settings.abusech_key is None  # empty value means "not set"
    assert settings.opentip_daily_limit == 2000
    assert settings.disabled_sources == {"crtsh", "rdap"}
    assert settings.secret_values() == [OTX]
    assert OTX not in repr(settings)


def test_settings_defaults_are_safe() -> None:
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.host == "127.0.0.1"
    assert settings.secret_values() == []


def _record(msg: str, *args: object, exc: bool = False) -> logging.LogRecord:
    exc_info = None
    if exc:
        try:
            raise RuntimeError(f"boom with {OTX}")
        except RuntimeError:
            import sys

            exc_info = sys.exc_info()
    return logging.LogRecord("t", logging.ERROR, __file__, 1, msg, args, exc_info)


def test_masking_filter_scrubs_message_args_and_traceback() -> None:
    flt = SecretMaskingFilter([OTX, "abc"])  # too-short secrets are ignored
    record = _record("key=%s url=%s", OTX, "https://x/?k=" + OTX, exc=True)
    assert flt.filter(record)
    assert OTX not in record.getMessage() and record.getMessage().count(MASK) == 2
    assert record.exc_text is not None and OTX not in record.exc_text
    assert "abc" not in flt._secrets


def test_json_formatter_includes_scrubbed_exception() -> None:
    record = _record("failed", exc=True)
    SecretMaskingFilter([OTX]).filter(record)
    payload = json.loads(JsonFormatter().format(record))
    assert payload["level"] == "ERROR" and payload["msg"] == "failed"
    assert "RuntimeError" in payload["exc"] and OTX not in payload["exc"]


def test_json_formatter_raw_exception() -> None:
    payload = json.loads(JsonFormatter().format(_record("x", exc=True)))
    assert "RuntimeError" in payload["exc"]


def test_setup_logging_installs_single_masked_handler() -> None:
    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    try:
        setup_logging("debug", [OTX])
        assert len(root.handlers) == 1 and root.level == logging.DEBUG
        assert any(isinstance(f, SecretMaskingFilter) for f in root.handlers[0].filters)
    finally:
        root.handlers[:] = saved_handlers
        root.setLevel(saved_level)
