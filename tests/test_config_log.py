import json
import logging

import pytest

from majesticti.config import Settings
from majesticti.log import (
    ACCESS_LOGGER,
    MASK,
    URL_LOGGERS,
    AccessPathFilter,
    JsonFormatter,
    SecretMaskingFilter,
    redact_path,
    setup_logging,
)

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


# --- indicators stay out of the log (a private check leaves no trace) ----------------------


def test_redact_path() -> None:
    assert redact_path("/api/v1/ioc/evil.ru") == f"/api/v1/ioc/{MASK}"
    assert redact_path("/api/v1/ioc/hxxp%3A%2F%2Fevil.ru%2Fa?x=1") == f"/api/v1/ioc/{MASK}?{MASK}"
    layer = "/api/v1/check/c1/navigator"
    assert redact_path(f"{layer}?ioc=8.8.8.8") == f"{layer}?{MASK}"
    assert redact_path("/reports?q=evil.ru") == f"/reports?{MASK}"
    assert redact_path("/api/v1/check/c1") == "/api/v1/check/c1"  # ids are not indicators
    assert redact_path("/static/app.css?v=0.7.2") == f"/static/app.css?{MASK}"


def _access(path: str) -> logging.LogRecord:
    # What uvicorn logs: '%s - "%s %s HTTP/%s" %d', (client, method, path, version, status).
    return logging.LogRecord(
        ACCESS_LOGGER, logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
        ("10.0.0.5:5123", "GET", path, "1.1", 200), None,
    )  # fmt: skip


def test_access_filter_hides_indicators() -> None:
    record = _access("/api/v1/ioc/a5a80891a1781515439afb2371a01bbf?x=8.8.8.8")
    assert AccessPathFilter().filter(record)
    message = record.getMessage()
    assert message == f'10.0.0.5:5123 - "GET /api/v1/ioc/{MASK}?{MASK} HTTP/1.1" 200'
    odd = logging.LogRecord(ACCESS_LOGGER, logging.INFO, __file__, 1, "plain", None, None)
    assert AccessPathFilter().filter(odd) and odd.getMessage() == "plain"


@pytest.mark.parametrize(
    ("level", "url_level"), [("info", logging.WARNING), ("debug", logging.NOTSET)]
)
def test_setup_logging_quiets_request_urls(level: str, url_level: int) -> None:
    root, access = logging.getLogger(), logging.getLogger(ACCESS_LOGGER)
    saved = root.handlers[:], root.level, access.filters[:]
    try:
        setup_logging(level, [])
        setup_logging(level, [])  # called once per app: filters do not pile up
        assert [logging.getLogger(n).level for n in URL_LOGGERS] == [url_level, url_level]
        assert sum(isinstance(f, AccessPathFilter) for f in access.filters) == 1
    finally:
        root.handlers[:], access.filters[:] = saved[0], saved[2]
        root.setLevel(saved[1])
        for name in URL_LOGGERS:
            logging.getLogger(name).setLevel(logging.NOTSET)
