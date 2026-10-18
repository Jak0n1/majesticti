"""HTTP hardening for the UI and API (TZ NF-S-5, NF-S-6, F-UI-9).

- Host check: answers only to MTI_ALLOWED_HOSTS, so a malicious site cannot reach the
  local instance through DNS rebinding.
- Origin check: state-changing requests from another origin are refused (CSRF). The JSON
  API already needs a CORS preflight that we never grant; this also covers form posts.
- Security headers on every response; the CSP allows only same-origin resources, so the
  UI works in isolated networks and injected markup cannot load or run anything.

Pure ASGI (not BaseHTTPMiddleware) so SSE responses keep streaming.
"""

from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# Body limits. FastAPI reads and parses a JSON body before the login dependency runs, so the
# middleware decides who may send one at all:
# - logged-in users (or anyone when auth is off): up to MAX_BODY_BYTES — 1 MB of text
#   (MAX_INPUT_BYTES) as JSON can grow up to 6× through escaping (Python `requests` turns
#   non-ASCII into \uXXXX); tests keep this ≥ 6 × MAX_INPUT_BYTES and in sync with Caddy;
# - anonymous requests: only the login/logout forms, up to ANON_BODY_BYTES;
# - anything else anonymous: 401 before a single body byte is read.
MAX_BODY_MIB = 7
MAX_BODY_BYTES = MAX_BODY_MIB * 1024 * 1024
ANON_BODY_BYTES = 16 * 1024
ANON_BODY_PATHS = frozenset({"/login", "/logout"})
TOO_LARGE = f"Слишком большой запрос (больше {MAX_BODY_MIB} МБ)"
TOO_LARGE_FORM = "Слишком большой запрос (форма больше 16 КБ)"
LOGIN_REQUIRED = "Нужен вход: cookie сессии или заголовок Authorization: Bearer <токен>"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

# Decides whether a request may send a body (a valid session or API token).
Authenticate = Callable[[Scope], Awaitable[bool]]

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
    def __init__(
        self,
        app: ASGIApp,
        *,
        allowed_hosts: frozenset[str],
        authenticate: Authenticate | None = None,
    ) -> None:
        self.app = app
        self.any_host = "*" in allowed_hosts
        # Loopback names are always fine: the container healthcheck uses them, and DNS
        # rebinding needs the attacker's own domain in the Host header, not "localhost".
        self.allowed_hosts = frozenset(h.lower() for h in allowed_hosts) | LOOPBACK_HOSTS
        self.authenticate = authenticate

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        started = False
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

        async def refuse(status: int, detail: str, **extra: str) -> None:
            response = JSONResponse({"detail": detail}, status, headers=extra or None)
            await response(scope, receive, send_with_headers)

        host = headers.get("host", "")
        if not self.any_host and _hostname(host) not in self.allowed_hosts:
            response = PlainTextResponse(
                "Host не разрешён. Добавьте его в MTI_ALLOWED_HOSTS.", status_code=400
            )
            await response(scope, receive, send_with_headers)
            return
        if scope["method"] in SAFE_METHODS:
            await self.app(scope, receive, send_with_headers)
            return

        origin = headers.get("origin")
        if origin is not None and urlsplit(origin).netloc.lower() != host.lower():
            response = PlainTextResponse("Запрос с другого источника отклонён", 403)
            await response(scope, receive, send_with_headers)
            return

        if scope["path"] in ANON_BODY_PATHS:
            limit, too_large = ANON_BODY_BYTES, TOO_LARGE_FORM
        elif self.authenticate is not None and not await self.authenticate(scope):
            await refuse(401, LOGIN_REQUIRED, **{"WWW-Authenticate": "Bearer"})
            return
        else:
            limit, too_large = MAX_BODY_BYTES, TOO_LARGE

        declared = headers.get("content-length")
        if declared is not None:
            # isdigit() alone accepts "²" and other non-ASCII digits that int() rejects.
            if not (declared.isascii() and declared.isdigit()):
                await refuse(400, "Неверный Content-Length")
                return
            if int(declared) > limit:
                await refuse(413, too_large)
                return

        received = 0

        async def limited_receive() -> Message:
            """Bodies without Content-Length (chunked) are cut off at the same limit.

            Once the response has started, nothing buffers the body any more (an SSE
            stream's disconnect listener only drops it), so messages pass through as they
            are: a 413 is impossible then, and faking a disconnect makes uvicorn log errors.
            """
            nonlocal received
            message = await receive()
            if message["type"] == "http.request" and not started:
                received += len(message.get("body", b""))
                if received > limit:
                    # An HTTPException survives FastAPI's body parsing and becomes a JSON 413.
                    raise HTTPException(413, too_large)
            return message

        await self.app(scope, limited_receive, send_with_headers)
