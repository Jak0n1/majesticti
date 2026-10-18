"""Web UI: pages, static assets and HTTP hardening (TZ §4.4, NF-S-5..7, F-UI-9)."""

import json
import re
from importlib.resources import files
from pathlib import Path
from typing import Any

from fakes import make_connector
from test_api import client_for, run_check

from majesticti.core.extract import MAX_INPUT_BYTES
from majesticti.core.models import SourceVerdict, Trust
from majesticti.web.security import (
    MAX_BODY_BYTES,
    MAX_BODY_MIB,
    TOO_LARGE,
    SecurityMiddleware,
)

WEB = files("majesticti.web")


async def test_pages_render_with_security_headers(tmp_path: Path) -> None:
    async with client_for(tmp_path) as api:
        for path in ("/", "/settings", "/case/INC-1", "/check/some-id"):
            page = await api.get(path)
            assert page.status_code == 200, path
            assert page.headers["content-type"].startswith("text/html")
            csp = page.headers["content-security-policy"]
            assert "default-src 'self'" in csp and "script-src 'self'" in csp
            assert "http" not in csp  # no external origins (F-UI-9)
            assert page.headers["x-frame-options"] == "DENY"
            assert page.headers["referrer-policy"] == "same-origin"
        for asset in ("app.js", "theme.js", "app.css", "favicon.svg"):
            assert (await api.get(f"/static/{asset}")).status_code == 200
        api_response = await api.get("/api/v1/health")
        assert "content-security-policy" in api_response.headers
        docs = await api.get("/docs")
        assert docs.status_code == 200 and "content-security-policy" not in docs.headers


async def test_check_page_is_a_shell_for_the_script(tmp_path: Path) -> None:
    async with client_for(tmp_path) as api:
        page = (await api.get("/check/abc-123")).text
    assert 'data-check-id="abc-123"' in page and "/static/app.js" in page
    assert 'id="input-panel" hidden' in page  # opened check: form folded away


async def test_host_header_must_be_allowed(tmp_path: Path) -> None:
    async with client_for(tmp_path) as api:
        rebinding = await api.get("/", headers={"Host": "evil.example"})
        assert rebinding.status_code == 400 and "MTI_ALLOWED_HOSTS" in rebinding.text
        assert (await api.get("/", headers={"Host": "localhost:8000"})).status_code == 200
    async with client_for(tmp_path, allowed_hosts="*") as api:
        assert (await api.get("/", headers={"Host": "ti.corp.example"})).status_code == 200


async def test_cross_origin_writes_are_refused(tmp_path: Path) -> None:
    async with client_for(tmp_path) as api:
        body = {"input": "8.8.8.8"}
        evil = await api.post("/api/v1/check", json=body, headers={"Origin": "http://evil.example"})
        assert evil.status_code == 403
        same = await api.post(
            "/api/v1/check", json=body, headers={"Origin": "http://127.0.0.1:8000"}
        )
        assert same.status_code == 201
        assert (await api.post("/api/v1/check", json=body)).status_code == 201  # curl, scripts
        # reading is always allowed (no state change)
        read = await api.get("/api/v1/health", headers={"Origin": "http://evil.example"})
        assert read.status_code == 200


async def test_user_text_is_escaped(tmp_path: Path) -> None:
    tag = '<script>alert(1)</script>"'
    async with client_for(tmp_path) as api:
        await run_check(api, case_tag=tag)
        index = (await api.get("/")).text
        case = (await api.get("/case/" + tag)).text
    for page in (index, case):
        assert "<script>alert(1)</script>" not in page
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


async def test_recent_checks_on_index_and_api(tmp_path: Path) -> None:
    async with client_for(tmp_path) as api:
        first, _ = await run_check(api, case_tag="INC-A")
        second, _ = await run_check(api)
        await run_check(api, private=True)  # never listed
        recent = (await api.get("/api/v1/checks")).json()
        index = (await api.get("/")).text
        bad = await api.get("/api/v1/checks", params={"limit": 0})
    assert [c["id"] for c in recent] == [second["check_id"], first["check_id"]]
    assert recent[0]["ioc_count"] == 3 and recent[0]["malicious"] == 1  # 8.8.8.8 via "hi"
    assert f'href="/check/{first["check_id"]}"' in index and "INC-A" in index
    assert bad.status_code == 422


async def test_case_tags_may_contain_slashes(tmp_path: Path) -> None:
    async with client_for(tmp_path) as api:
        created, _ = await run_check(api, case_tag="INC/2026/42")
        cases = (await api.get("/api/v1/cases/INC/2026/42")).json()
        page = (await api.get("/case/INC/2026/42")).text
    assert [c["id"] for c in cases] == [created["check_id"]]
    assert f'href="/check/{created["check_id"]}"' in page


async def test_settings_page_shows_status_not_keys(tmp_path: Path) -> None:
    connectors = [
        make_connector("hi", verdict=SourceVerdict.MALICIOUS, trust=Trust.HIGH),
        make_connector("keyed", key_setting="otx_key", api_key="secret-key-123", daily_limit=40),
        make_connector("nokey", key_setting="abusech_key"),
    ]
    async with client_for(tmp_path, connectors=connectors, disabled_sources="crtsh") as api:
        page = (await api.get("/settings")).text
    assert "secret-key-123" not in page
    assert "0 / 40" in page  # quota of the keyed source
    assert "не задан" in page and "выключен" in page and "не нужен" in page


def test_frontend_never_builds_html_from_data() -> None:
    """NF-S-5 guard: app.js inserts data as text only; no external resources (F-UI-9)."""
    script = WEB.joinpath("static/app.js").read_text(encoding="utf-8")
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in script, sink
    for path in ("templates/base.html", "templates/index.html", "static/app.css"):
        text = WEB.joinpath(path).read_text(encoding="utf-8")
        assert not re.search(r"""(src|href)=["']https?://|url\(\s*["']?https?://|@import""", text)


async def test_static_is_served_from_the_package(tmp_path: Path) -> None:
    async with client_for(tmp_path) as api:
        js = await api.get("/static/app.js")
    assert js.headers["content-type"].startswith(("text/javascript", "application/javascript"))
    assert "openCheck" in js.text


async def _raw_post(
    app: Any, size: int, *, declare: bool, extra_headers: list[tuple[bytes, bytes]] | None = None
) -> tuple[int, int, bytes]:
    """POST `size` bytes straight through ASGI; returns (status, bytes read, response body)."""
    chunk = b"x" * 65536
    consumed = 0
    status_code = 0
    body = b""

    async def receive() -> dict[str, Any]:
        nonlocal consumed
        if consumed < size:
            consumed += len(chunk)
            return {"type": "http.request", "body": chunk, "more_body": consumed < size}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code, body
        if message["type"] == "http.response.start":
            status_code = message["status"]
        elif message["type"] == "http.response.body":
            body += message.get("body", b"")

    headers = [(b"host", b"127.0.0.1:8000"), (b"content-type", b"application/json")]
    if declare:
        headers.append((b"content-length", str(size).encode()))
    headers += extra_headers or []
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/check",
        "raw_path": b"/api/v1/check",
        "query_string": b"",
        "headers": headers,
        "client": ("203.0.113.9", 1),
        "server": ("127.0.0.1", 8000),
        "scheme": "http",
        "http_version": "1.1",
        "root_path": "",
    }
    await app(scope, receive, send)
    return status_code, consumed, body


async def test_oversized_bodies_are_refused_before_login(tmp_path: Path) -> None:
    """FastAPI reads the body before the auth dependency runs: without a limit anyone who can
    reach the server makes it buffer arbitrary amounts of memory."""
    too_large = {"detail": TOO_LARGE}
    holder = client_for(tmp_path, auth_enabled=True)
    async with holder:
        status_code, consumed, body = await _raw_post(holder.app, 50 << 20, declare=True)
        assert (status_code, consumed) == (413, 0)  # refused by Content-Length, nothing read
        assert json.loads(body) == too_large
        status_code, consumed, body = await _raw_post(holder.app, 50 << 20, declare=False)
        assert status_code == 413 and consumed <= MAX_BODY_BYTES + 65536  # chunked: cut off
        assert json.loads(body) == too_large  # same JSON shape on both paths
        for bogus in (b"abc", b"\xb2", b"-1", b"1e9"):  # "\xb2" is "²": isdigit() but not int()
            status_code, consumed, body = await _raw_post(
                holder.app, 0, declare=False, extra_headers=[(b"content-length", bogus)]
            )
            assert status_code == 400, bogus
            assert json.loads(body) == {"detail": "Неверный Content-Length"}


async def test_largest_legitimate_body_fits(tmp_path: Path) -> None:
    """1 MB of text is allowed (MAX_INPUT_BYTES); as JSON it can grow 6×: Python `requests`
    escapes every non-ASCII character, control bytes become \\u00XX."""
    assert MAX_BODY_BYTES >= 6 * MAX_INPUT_BYTES
    worst = "\x01" * (MAX_INPUT_BYTES - 16) + " 8.8.8.8"
    cyrillic = ("отчёт " * (MAX_INPUT_BYTES // 11))[: MAX_INPUT_BYTES // 2 - 16] + " 8.8.8.8"
    async with client_for(tmp_path, with_reports=True) as api:
        for text in (worst, cyrillic):
            payload = json.dumps({"title": "большой отчёт", "text": text}, ensure_ascii=True)
            assert len(text.encode()) <= MAX_INPUT_BYTES < len(payload) <= MAX_BODY_BYTES
            response = await api.post(
                "/api/v1/reports", content=payload, headers={"Content-Type": "application/json"}
            )
            assert response.status_code == 201, response.text


async def test_body_over_limit_after_response_start_ends_quietly() -> None:
    """An SSE stream reads the body to notice disconnects after its response has started;
    an exception there would only produce a 500 traceback."""
    seen: list[str] = []

    async def streaming_app(scope: Any, receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        while (message := await receive())["type"] != "http.disconnect":
            seen.append(message["type"])
        seen.append("disconnect")

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"x" * (1 << 20), "more_body": True}

    async def send(message: dict[str, Any]) -> None:
        return None

    middleware = SecurityMiddleware(streaming_app, allowed_hosts=frozenset({"127.0.0.1"}))
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/check/x/stream",
        "headers": [(b"host", b"127.0.0.1")],
    }
    await middleware(scope, receive, send)
    assert seen[-1] == "disconnect" and len(seen) == MAX_BODY_MIB + 1


def test_caddy_limit_matches_the_app() -> None:
    caddyfile = (Path(__file__).parent.parent / "deploy" / "Caddyfile").read_text()
    assert f"max_size {MAX_BODY_MIB}MiB" in caddyfile  # MiB: Caddy's "MB" is decimal
    assert f"больше {MAX_BODY_MIB} МБ" in caddyfile and TOO_LARGE.split("(")[1] in caddyfile
