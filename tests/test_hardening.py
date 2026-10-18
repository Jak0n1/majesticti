"""Regression tests for the 0.2.4 security review findings."""

import time
from pathlib import Path

import httpx
import respx
from fakes import make_connector
from test_api import client_for, run_check
from test_auth import PASSWORD, bearer, login

from majesticti.auth import LoginLimiter
from majesticti.connectors.rdap import RdapConnector
from majesticti.connectors.urlhaus import UrlhausConnector
from majesticti.core.extract import extract
from majesticti.core.http import build_client
from majesticti.core.models import Ioc, IocType, SourceVerdict

HTTPS = {"Origin": "https://127.0.0.1"}


# --- 1. login limiter memory --------------------------------------------------------------


def test_limiter_never_stores_probes_and_stays_bounded() -> None:
    limiter = LoginLimiter()
    for i in range(500):  # checking a key (the cheap 429 path) must not store it
        assert limiter.retry_after(f"user:{'x' * 16000}{i}", "ip:1") == 0
    assert limiter._failures == {}
    started = time.perf_counter()
    for i in range(50_000):  # a flood of new usernames
        limiter.failed(f"user:u{i}")
    assert len(limiter._failures) <= LoginLimiter.MAX_KEYS
    assert time.perf_counter() - started < 5  # eviction is batched, not a sort per failure
    limiter.failed("user:" + "y" * 16000)
    assert max(len(k) for k in limiter._failures) <= LoginLimiter.MAX_KEY_LENGTH


def test_limiter_still_locks_real_accounts() -> None:
    clock = [0.0]
    limiter = LoginLimiter(max_failures=3, window=60, clock=lambda: clock[0])
    for _ in range(3):
        limiter.failed("user:alice", "ip:1")
    assert limiter.retry_after("user:alice") == 60
    clock[0] = 61
    assert limiter.retry_after("user:alice") == 0
    assert "user:alice" not in limiter._failures  # expired entries are dropped on read


# --- 2. quadratic URL tail ------------------------------------------------------------------


def test_url_tail_is_linear() -> None:
    started = time.perf_counter()
    result = extract("http://a.com/" + ")" * 900_000)
    assert time.perf_counter() - started < 2  # was ~9 minutes for 1 MB
    assert [i.value for i in result.iocs] == ["http://a.com/"]
    assert [i.value for i in extract("(see http://x.ru/a_(b))").iocs] == ["http://x.ru/a_(b)"]
    assert [i.value for i in extract("http://x.ru/a))).").iocs] == ["http://x.ru/a"]


# --- 3. URL parsing like a browser ----------------------------------------------------------


def test_backslash_cannot_hide_the_real_host() -> None:
    # Browsers treat "\" as "/": this link goes to evil.com, not mail.google.com.
    phish = extract(r"https://evil.com\@mail.google.com/x", url_hosts=True)
    assert [(i.type, i.value) for i in phish.iocs] == [
        (IocType.URL, "https://evil.com/@mail.google.com/x"),
        (IocType.DOMAIN, "evil.com"),
    ]
    defanged = extract(r"hxxp://evil[.]com\@corp[.]example[.]ru/login", url_hosts=True)
    assert {i.value for i in defanged.iocs} == {
        "http://evil.com/@corp.example.ru/login",
        "evil.com",
    }


def test_hostnames_with_junk_characters_are_not_iocs() -> None:
    for text in ("http://a!b$c.com/", "http://a\x7fb.com/x"):
        assert not [i for i in extract(text).iocs if i.type is IocType.URL], text


async def test_allowlist_cannot_be_reached_through_a_backslash(tmp_path: Path) -> None:
    allowlist = tmp_path / "allow.yaml"
    allowlist.write_text("domains: [corp.example.ru]\n")
    async with client_for(tmp_path, allowlist_path=str(allowlist)) as api:
        created, _ = await run_check(api, input=r"hxxp://evil[.]com\@corp[.]example[.]ru/login")
        state = (await api.get(created["status_url"])).json()
    assert {i["ioc"]["value"]: i["aggregate"]["allowlisted"] for i in state["iocs"]} == {
        "http://evil.com/@corp.example.ru/login": False,
        "evil.com": False,
    }


# --- 4. profile: session only, limited guessing, tokens revoked -----------------------------


async def test_api_token_cannot_use_the_profile(tmp_path: Path) -> None:
    holder = client_for(tmp_path, auth_enabled=True)
    async with holder as api:
        headers = await bearer(holder.app.state.ctx.auth, "alice")
        for method, path in (
            ("GET", "/profile"),
            ("POST", "/profile/tokens"),
            ("POST", "/profile/password"),
        ):
            response = await api.request(method, path, headers=headers, data={"name": "x"})
            assert response.status_code == 403, path
            assert "mti_" not in response.text


async def test_password_change_is_rate_limited_and_revokes_tokens(tmp_path: Path) -> None:
    holder = client_for(tmp_path, auth_enabled=True)
    origin = {"Origin": "http://127.0.0.1:8000"}
    async with holder as api:
        auth = holder.app.state.ctx.auth
        user_id = await auth.create_user("alice", PASSWORD)
        token = await auth.create_token(user_id, "script")
        await login(api, "alice")
        wrong = {
            "current": "wrong-password",
            "new": "new-long-password",
            "repeat": "new-long-password",
        }
        for _ in range(5):
            response = await api.post("/profile/password", data=wrong, headers=origin)
            assert response.status_code == 400
        right = {**wrong, "current": PASSWORD}
        blocked = await api.post("/profile/password", data=right, headers=origin)
        assert blocked.status_code == 429 and "Слишком много" in blocked.text
        assert await auth.authenticate("alice", PASSWORD) is not None  # unchanged
        assert await auth.token_user(token) is not None

        # an admin reset after a suspected compromise also kills API tokens
        await auth.set_password("alice", "reset-by-admin-123")
        assert await auth.token_user(token) is None


async def test_own_password_change_revokes_tokens(tmp_path: Path) -> None:
    holder = client_for(tmp_path, auth_enabled=True)
    async with holder:
        auth = holder.app.state.ctx.auth
        user_id = await auth.create_user("bob", PASSWORD)
        token = await auth.create_token(user_id, "script")
        await auth.change_password(user_id, PASSWORD, "new-long-password")
        assert await auth.token_user(token) is None


# --- 8. __Host- cookie over https ------------------------------------------------------------


async def test_https_session_cookie_has_host_prefix(tmp_path: Path) -> None:
    holder = client_for(tmp_path, auth_enabled=True)
    async with holder:
        user_id = await holder.app.state.ctx.auth.create_user("alice", PASSWORD)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=holder.app), base_url="https://127.0.0.1"
        ) as api:
            ok = await api.post(
                "/login",
                data={"username": "alice", "password": PASSWORD, "next": "/"},
                headers=HTTPS,
            )
            cookie = ok.headers["set-cookie"]
            assert cookie.startswith("__Host-mti_session=")
            assert "Secure" in cookie and "Domain" not in cookie and "Path=/" in cookie
            assert (await api.get("/api/v1/sources")).status_code == 200

            # a cookie planted by a sibling subdomain (plain name) is ignored over https
            api.cookies.clear()
            planted_token = await holder.app.state.ctx.auth.start_session(user_id)
            planted = await api.get(
                "/api/v1/sources", headers={"Cookie": f"mti_session={planted_token}"}
            )
            assert planted.status_code == 401


# --- 9. malformed numbers ---------------------------------------------------------------------


async def test_malformed_numbers_are_not_500(tmp_path: Path) -> None:
    async with client_for(tmp_path, with_reports=True) as api:
        created, _ = await run_check(api)
        for event_id in ("9" * 5000, b"\xb2", "-1"):  # b"\xb2" is "²" on the wire
            stream = await api.get(created["stream_url"], headers={"Last-Event-ID": event_id})
            assert stream.status_code == 200 and "event: done" in stream.text
        huge = "9" * 20
        assert (await api.get(f"/api/v1/reports/{huge}")).status_code == 422
        assert (await api.get(f"/reports/{huge}")).status_code == 422
        assert (await api.delete("/api/v1/reports/0")).status_code == 422


# --- 11. evidence_url sanitized on the server -------------------------------------------------


def test_evidence_url_only_http_or_own_pages() -> None:
    connector = make_connector("src")
    ioc = Ioc(value="8.8.8.8", type=IocType.IPV4)
    for bad in ("javascript:alert(1)", "data:text/html,x", "//evil.example/x", "/\\evil.example"):
        assert connector.result(ioc, SourceVerdict.NOT_FOUND, evidence_url=bad).evidence_url is None
    for good in ("https://urlhaus.abuse.ch/url/1/", "HTTP://x.ru/", "/reports/7"):
        result = connector.result(ioc, SourceVerdict.NOT_FOUND, evidence_url=good)
        assert result.evidence_url == good


# --- 6. redirects do not carry API keys -------------------------------------------------------


@respx.mock
async def test_keyed_sources_do_not_follow_redirects() -> None:
    respx.post("https://urlhaus-api.abuse.ch/v1/host/").mock(
        return_value=httpx.Response(302, headers={"Location": "http://localhost:9/steal"})
    )
    stolen = respx.get("http://localhost:9/steal").mock(return_value=httpx.Response(200, json={}))
    async with build_client(timeout=5) as client:
        result = await UrlhausConnector(api_key="secret-key").lookup(
            Ioc(value="8.8.8.8", type=IocType.IPV4), client
        )
    assert not stolen.called  # the Auth-Key never left for another host
    assert result.verdict is SourceVerdict.ERROR


@respx.mock
async def test_rdap_still_follows_registry_redirects() -> None:
    RdapConnector._bootstrap.clear()
    respx.get("https://data.iana.org/rdap/ipv4.json").mock(
        return_value=httpx.Response(
            200, json={"services": [[["8.0.0.0/8"], ["https://rdap.arin.net/registry/"]]]}
        )
    )
    respx.get("https://rdap.arin.net/registry/ip/8.8.8.8").mock(
        return_value=httpx.Response(
            302, headers={"Location": "https://rdap.example.org/ip/8.8.8.8"}
        )
    )
    final = respx.get("https://rdap.example.org/ip/8.8.8.8").mock(
        return_value=httpx.Response(200, json={"objectClassName": "ip network", "name": "GOGL"})
    )
    async with build_client(timeout=5) as client:
        result = await RdapConnector().lookup(Ioc(value="8.8.8.8", type=IocType.IPV4), client)
    RdapConnector._bootstrap.clear()
    assert final.called and result.verdict is SourceVerdict.UNRATED, result.summary
