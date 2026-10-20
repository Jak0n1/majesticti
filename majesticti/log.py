"""Logging setup: JSON lines to stdout with API keys scrubbed (TZ NF-S-2).

Indicators stay out of the log too, so a private check leaves no trace: the HTTP client logs every
request URL (with the IOC in it) at INFO, and uvicorn's access log has the paths of the portal's
own API (/api/v1/ioc/<IOC>, ?ioc=…, ?q=…).
"""

import json
import logging
import re
from collections.abc import Iterable
from datetime import UTC, datetime

MASK = "***"
# Libraries that log request URLs: quiet below WARNING unless the log level is DEBUG.
URL_LOGGERS = ("httpx", "httpcore")
ACCESS_LOGGER = "uvicorn.access"
_IOC_PATH = re.compile(r"^(/api/v1/ioc/)[^?]+")


def redact_path(path: str) -> str:
    """'/api/v1/ioc/evil.ru' → '/api/v1/ioc/***'; any query string → '?***'."""
    path, query = path.partition("?")[::2]
    return _IOC_PATH.sub(r"\g<1>" + MASK, path) + (f"?{MASK}" if query else "")


class AccessPathFilter(logging.Filter):
    """uvicorn access records: args are (client, method, path with query, http version, status)."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            record.args = (*args[:2], redact_path(args[2]), *args[3:])
        return True


class SecretMaskingFilter(logging.Filter):
    """Replaces known secret values in the rendered message and exception text."""

    def __init__(self, secrets: Iterable[str]) -> None:
        super().__init__()
        # Longest first so that a secret containing another one is fully masked.
        self._secrets = sorted({s for s in secrets if len(s) >= 4}, key=len, reverse=True)

    def scrub(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, MASK)
        return text

    def filter(self, record: logging.LogRecord) -> bool:
        if self._secrets:
            record.msg = self.scrub(record.getMessage())
            record.args = None
            if record.exc_info:
                record.exc_text = self.scrub(logging.Formatter().formatException(record.exc_info))
                record.exc_info = None
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        elif record.exc_text:
            payload["exc"] = record.exc_text
        return json.dumps(payload, ensure_ascii=False)


def setup_logging(level: str, secrets: Iterable[str]) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    handler.addFilter(SecretMaskingFilter(secrets))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    debug = root.level <= logging.DEBUG
    for name in URL_LOGGERS:
        logging.getLogger(name).setLevel(logging.NOTSET if debug else logging.WARNING)
    access = logging.getLogger(ACCESS_LOGGER)
    access.filters[:] = [f for f in access.filters if not isinstance(f, AccessPathFilter)]
    access.addFilter(AccessPathFilter())
