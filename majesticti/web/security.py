"""HTTP hardening for the UI and API (TZ NF-S-5, NF-S-6, F-UI-9).

- Host check: answers only to MTI_ALLOWED_HOSTS, so a malicious site cannot reach the
  local instance through DNS rebinding.
- Origin check: state-changing requests from another origin are refused (CSRF). The JSON
  API already needs a CORS preflight that we never grant; this also covers form posts.
- Security headers on every response; the CSP allows only same-origin resources, so the
  UI works in isolated networks and injected markup cannot load or run anything.

Pure ASGI (not BaseHTTPMiddleware) so SSE responses keep streaming.
"""

from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from majesticti.core.extract import MAX_INPUT_BYTES

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# The limit matters because FastAPI reads and parses the body before the login check runs:
# without it anyone who can reach the server could make it buffer gigabytes. The biggest
# legitimate body is MAX_INPUT_BYTES of text (check, report) as JSON, and JSON escaping can
# grow it up to 6× (`\u0430` for each byte pair of Cyrillic with ensure_ascii, `\u0001` for
# control bytes) — Python `requests` escapes non-ASCII by default. deploy/Caddyfile uses the
# same value (`max_size 7MiB`); tests keep them in sync.
MAX_BODY_MIB = 7
MAX_BODY_BYTES = MAX_BODY_MIB * 1024 * 1024
assert MAX_BODY_BYTES >= 6 * MAX_INPUT_BYTES  # noqa: S101 — import-time sanity check
TOO_LARGE = f"Слишком большой запрос (больше {MAX_BODY_MIB} МБ)"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

CSP = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]
)
HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # Source pages opened from the UI must not learn the check URL. Not "no-referrer":
    # with it browsers send `Origin: null` on form posts, and the CSRF check refuses them.
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
}
# FastAPI's Swagger UI / ReDoc load their assets from a CDN; they get no CSP.
DOCS_PATHS = ("/docs", "/redoc")


def _hostname(host_header: str) -> str:
    """'127.0.0.1:8000' → '127.0.0.1', '[::1]:8000' → '::1'."""
    return (urlsplit(f"//{host_header}").hostname or "").lower()


class SecurityMiddleware:
    def __init__(self, app: ASGIApp, *, allowed_hosts: frozenset[str]) -> None:
        self.app = app
        self.any_host = "*" in allowed_hosts
        # Loopback names are always fine: the container healthcheck uses them, and DNS
        # rebinding needs the attacker's own domain in the Host header, not "localhost".
        self.allowed_hosts = frozenset(h.lower() for h in allowed_hosts) | LOOPBACK_HOSTS

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        host = headers.get("host", "")
        if not self.any_host and _hostname(host) not in self.allowed_hosts:
            response = PlainTextResponse(
                "Host не разрешён. Добавьте его в MTI_ALLOWED_HOSTS.", status_code=400
            )
            await response(scope, receive, send)
            return
        origin = headers.get("origin")
        if (
            scope["method"] not in SAFE_METHODS
            and origin is not None
            and urlsplit(origin).netloc.lower() != host.lower()
        ):
            response = PlainTextResponse("Запрос с другого источника отклонён", 403)
            await response(scope, receive, send)
            return

        declared = headers.get("content-length")
        if declared is not None:
            # isdigit() alone accepts "²" and other non-ASCII digits that int() rejects.
            if not (declared.isascii() and declared.isdigit()):
                await JSONResponse({"detail": "Неверный Content-Length"}, 400)(scope, receive, send)
                return
            if int(declared) > MAX_BODY_BYTES:
                await JSONResponse({"detail": TOO_LARGE}, 413)(scope, receive, send)
                return

        received = 0
        started = False

        async def limited_receive() -> Message:
            """Bodies without Content-Length (chunked) are cut off at the same limit."""
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > MAX_BODY_BYTES:
                    if started:
                        # e.g. an SSE stream's disconnect listener: no 413 is possible any
                        # more, so end the connection quietly instead of a 500 traceback.
                        return {"type": "http.disconnect"}
                    # An HTTPException survives FastAPI's body parsing and becomes a JSON 413.
                    raise HTTPException(413, TOO_LARGE)
            return message

        with_csp = not scope["path"].startswith(DOCS_PATHS)

        async def send_with_headers(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                out = MutableHeaders(scope=message)
                for name, value in HEADERS.items():
                    out.setdefault(name, value)
                if with_csp:
                    out.setdefault("Content-Security-Policy", CSP)
            await send(message)

        await self.app(scope, limited_receive, send_with_headers)
