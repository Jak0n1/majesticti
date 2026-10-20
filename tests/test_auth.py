"""Team accounts: passwords, sessions, API tokens, login pages, CLI (TZ F-AD-3, F-API-4)."""

import re
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select, update
from test_api import TEXT, client_for

from majesticti.auth import (
    AuthError,
    AuthRepo,
    LoginLimiter,
    hash_password,
    needs_rehash,
    verify_password,
)
from majesticti.cli import main
from majesticti.db.engine import make_engine, make_sessionmaker, upgrade
from majesticti.db.models import ApiToken, User
from majesticti.db.repo import Sessions

PASSWORD = "correct-horse-battery"
ORIGIN = {"Origin": "http://127.0.0.1:8000"}


# --- passwords and the login limiter ------------------------------------------------------


def test_password_hashing() -> None:
    stored = hash_password(PASSWORD)
    assert stored.startswith("scrypt$") and PASSWORD not in stored
    assert verify_password(PASSWORD, stored)
    assert not verify_password("wrong-password", stored)
    assert hash_password(PASSWORD) != stored  # salted
    for broken in ("", "md5$abc", "scrypt$1$2", "scrypt$x$8$1$AAAA$AAAA"):
        assert not verify_password(PASSWORD, broken)


def test_login_limiter() -> None:
    clock = [0.0]
    limiter = LoginLimiter(max_failures=3, window=60, clock=lambda: clock[0])
    for _ in range(3):
        assert limiter.retry_after("user:a", "ip:1") == 0
        limiter.failed("user:a", "ip:1")
    assert limiter.retry_after("user:a") == 60
    assert limiter.retry_after("user:b", "ip:1") == 60  # same address, other account
    assert limiter.retry_after("user:b", "ip:2") == 0
    clock[0] = 61
    assert limiter.retry_after("user:a", "ip:1") == 0  # window passed
    limiter.failed("user:a")
    limiter.succeeded("user:a")
    assert limiter.retry_after("user:a") == 0


# --- repository ---------------------------------------------------------------------------


@pytest.fixture
async def sessions(tmp_path: Path) -> AsyncIterator[Sessions]:
    url = f"sqlite+aiosqlite:///{tmp_path / 'auth.db'}"
    await upgrade(url)
    engine = make_engine(url)
    yield make_sessionmaker(engine)
    await engine.dispose()


async def test_users_and_authentication(sessions: Sessions) -> None:
    auth = AuthRepo(sessions)
    await auth.create_user("  Alice ", PASSWORD, is_admin=True)
    for bad_name in ("", "bob smith", "x" * 65, "<script>"):
        with pytest.raises(AuthError):
            await auth.create_user(bad_name, PASSWORD)
    with pytest.raises(AuthError, match="уже существует"):
        await auth.create_user("ALICE", PASSWORD)
    with pytest.raises(AuthError, match="не короче"):
        await auth.create_user("bob", "short")

    user = await auth.authenticate("alice", PASSWORD)
    assert user is not None and user.username == "alice" and user.is_admin
    assert await auth.authenticate("alice", "wrong-password") is None
    assert await auth.authenticate("nobody", PASSWORD) is None
    assert await auth.authenticate("<bad name>", PASSWORD) is None
    [info] = await auth.list_users()
    assert info.last_login_at is not None and info.is_active

    await auth.set_active("alice", False)
    assert await auth.authenticate("alice", PASSWORD) is None
    await auth.set_active("alice", True)
    await auth.set_password("alice", "another-long-password")
    assert await auth.authenticate("alice", "another-long-password") is not None
    with pytest.raises(AuthError, match="не найден"):
        await auth.set_password("ghost", "another-long-password")


async def test_old_password_hash_is_upgraded_on_login(
    sessions: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    import majesticti.auth as auth_module

    async def stored() -> str:
        async with sessions() as session:
            return await session.scalar(select(User.password_hash)) or ""

    auth = AuthRepo(sessions)
    with monkeypatch.context() as m:
        m.setattr(auth_module, "_SCRYPT", {"n": 2**14, "r": 8, "p": 1})  # 0.2.4 parameters
        await auth.create_user("alice", PASSWORD)
    old = await stored()
    assert old.startswith("scrypt$16384$8$1$") and needs_rehash(old)

    assert await auth.authenticate("alice", "wrong-password") is None
    assert await stored() == old  # only a correct password upgrades
    assert await auth.authenticate("alice", PASSWORD) is not None
    new = await stored()
    assert new.startswith("scrypt$16384$8$5$") and not needs_rehash(new)
    assert await auth.authenticate("alice", PASSWORD) is not None
    assert await stored() == new


async def test_sessions_expire_slide_and_end(sessions: Sessions) -> None:
    now = [datetime(2026, 10, 18, 12, tzinfo=UTC)]
    auth = AuthRepo(sessions, session_ttl=timedelta(hours=1), clock=lambda: now[0])
    user_id = await auth.create_user("alice", PASSWORD)
    token = await auth.start_session(user_id)
    assert (await auth.session_user(token)) is not None
    assert await auth.session_user("forged") is None

    now[0] += timedelta(minutes=50)
    assert await auth.session_user(token) is not None  # used: expiry slides forward
    now[0] += timedelta(minutes=50)
    assert await auth.session_user(token) is not None
    now[0] += timedelta(minutes=61)
    assert await auth.session_user(token) is None  # idle for longer than the TTL

    token = await auth.start_session(user_id)
    await auth.end_session(token)
    assert await auth.session_user(token) is None

    first, second = await auth.start_session(user_id), await auth.start_session(user_id)
    await auth.end_other_sessions(user_id, keep=second)
    assert await auth.session_user(first) is None and await auth.session_user(second)

    await auth.set_password("alice", "another-long-password")  # admin reset ends sessions
    assert await auth.session_user(second) is None


async def test_disabling_a_user_ends_sessions_and_tokens(sessions: Sessions) -> None:
    auth = AuthRepo(sessions)
    user_id = await auth.create_user("bob", PASSWORD)
    session = await auth.start_session(user_id)
    token = await auth.create_token(user_id, "script")
    await auth.set_active("bob", False)
    assert await auth.session_user(session) is None
    assert await auth.token_user(token) is None
    assert await auth.list_tokens(user_id) == []


async def test_api_tokens(sessions: Sessions) -> None:
    auth = AuthRepo(sessions)
    user_id = await auth.create_user("carol", PASSWORD)
    other_id = await auth.create_user("dave", PASSWORD)
    token = await auth.create_token(user_id, "  выгрузка  ")
    assert token.startswith("mti_") and len(token) > 40
    user = await auth.token_user(token)
    assert user is not None and user.username == "carol"
    assert await auth.token_user(token[4:]) is None  # no prefix
    assert await auth.token_user("mti_forged") is None
    [info] = await auth.list_tokens(user_id)
    assert info.name == "выгрузка" and info.last_used_at is not None
    await auth.revoke_token(other_id, info.id)  # not dave's token: nothing happens
    assert await auth.token_user(token) is not None
    await auth.revoke_token(user_id, info.id)
    assert await auth.token_user(token) is None


async def test_api_token_lifetime(sessions: Sessions) -> None:
    t0 = datetime(2026, 10, 20, 12, tzinfo=UTC)
    now = [t0]
    auth = AuthRepo(sessions, clock=lambda: now[0])  # MTI_API_TOKEN_DAYS=365, the default
    user_id = await auth.create_user("erin", PASSWORD)
    assert auth.token_terms() == [30, 90, 365] and auth.default_token_days() == 90
    month = await auth.create_token(user_id, "month", 30)
    default = await auth.create_token(user_id, "default")
    for bad in (0, 7, 400):
        with pytest.raises(AuthError):
            await auth.create_token(user_id, "x", bad)
    infos = {i.name: i for i in await auth.list_tokens(user_id)}
    assert infos["month"].expires_at == t0 + timedelta(days=30)
    assert infos["default"].expires_at == t0 + timedelta(days=90)

    now[0] = t0 + timedelta(days=30) - timedelta(seconds=1)
    assert await auth.token_user(month) is not None
    now[0] = t0 + timedelta(days=30)
    assert await auth.token_user(month) is None  # expired: refused like a forged token
    assert await auth.token_user(default) is not None

    # A token from before 0.7.3 has no end date: the limit counts from its creation.
    async with sessions.begin() as session:
        await session.execute(update(ApiToken).values(expires_at=None))
    now[0] = t0 + timedelta(days=364)
    assert await auth.token_user(default) is not None
    now[0] = t0 + timedelta(days=365)
    assert await auth.token_user(default) is None

    # The administrator lowers MTI_API_TOKEN_DAYS: tokens already issued get shorter.
    short = AuthRepo(sessions, token_days=60, clock=lambda: now[0])
    assert short.token_terms() == [30, 60] and short.default_token_days() == 60
    now[0] = t0
    fresh = await auth.create_token(user_id, "year", 365)
    now[0] = t0 + timedelta(days=61)
    assert await auth.token_user(fresh) is not None and await short.token_user(fresh) is None

    # No limit: a token without an end date can be made and lives on.
    endless = AuthRepo(sessions, token_days=0, clock=lambda: now[0])
    assert endless.token_terms() == [30, 90, 365, 0]
    forever = await endless.create_token(user_id, "forever", 0)
    now[0] = t0 + timedelta(days=3650)
    assert await endless.token_user(forever) is not None
    assert {i.name: i.expires_at for i in await endless.list_tokens(user_id)}["forever"] is None


async def test_change_own_password(sessions: Sessions) -> None:
    auth = AuthRepo(sessions)
    user_id = await auth.create_user("erin", PASSWORD)
    with pytest.raises(AuthError, match="Текущий пароль"):
        await auth.change_password(user_id, "wrong-password", "new-long-password")
    with pytest.raises(AuthError, match="не короче"):
        await auth.change_password(user_id, PASSWORD, "short")
    await auth.change_password(user_id, PASSWORD, "new-long-password")
    assert await auth.authenticate("erin", "new-long-password") is not None


# --- HTTP: API and pages with auth on -----------------------------------------------------


async def login(api: httpx.AsyncClient, username: str, password: str = PASSWORD) -> httpx.Response:
    return await api.post(
        "/login",
        data={"username": username, "password": password, "next": "/"},
        headers=ORIGIN,
    )


async def bearer(auth: AuthRepo, username: str) -> dict[str, str]:
    user_id = await auth.create_user(username, PASSWORD)
    return {"Authorization": f"Bearer {await auth.create_token(user_id, 'test')}"}


async def test_api_requires_a_session_or_token(tmp_path: Path) -> None:
    holder = client_for(tmp_path, auth_enabled=True)
    async with holder as api:
        auth: AuthRepo = holder.app.state.ctx.auth
        assert (await api.get("/api/v1/health")).status_code == 200  # public
        denied = await api.post("/api/v1/check", json={"input": TEXT})
        assert denied.status_code == 401 and denied.headers["www-authenticate"] == "Bearer"
        assert (await api.get("/api/v1/sources")).status_code == 401
        forged = await api.get("/api/v1/sources", headers={"Authorization": "Bearer mti_nope"})
        assert forged.status_code == 401

        headers = await bearer(auth, "alice")
        created = await api.post("/api/v1/check", json={"input": TEXT}, headers=headers)
        assert created.status_code == 201
        state = (await api.get(created.json()["status_url"], headers=headers)).json()
        assert state["username"] == "alice"
        recent = (await api.get("/api/v1/checks", headers=headers)).json()
        assert recent[0]["username"] == "alice"


async def test_login_flow_and_session_cookie(tmp_path: Path) -> None:
    holder = client_for(tmp_path, auth_enabled=True)
    async with holder as api:
        page = await api.get("/")
        assert page.status_code == 303 and page.headers["location"] == "/login?next=/"
        check_page = await api.get("/check/abc?x=1")
        assert check_page.headers["location"] == "/login?next=/check/abc%3Fx%3D1"
        first_run = (await api.get("/login")).text
        assert "Пользователей пока нет" in first_run and "mti user add" in first_run

        await holder.app.state.ctx.auth.create_user("alice", PASSWORD)
        assert "Пользователей пока нет" not in (await api.get("/login")).text
        wrong = await login(api, "alice", "wrong-password")
        assert wrong.status_code == 401 and "Неверное имя" in wrong.text
        assert "mti_session" not in wrong.headers.get("set-cookie", "")

        ok = await login(api, "Alice")
        assert ok.status_code == 303 and ok.headers["location"] == "/"
        cookie = ok.headers["set-cookie"]
        assert "mti_session=" in cookie and "HttpOnly" in cookie and "SameSite=lax" in cookie
        assert "Secure" not in cookie  # plain http in tests; https behind Caddy sets it
        index = await api.get("/")
        assert index.status_code == 200 and 'href="/profile"' in index.text
        assert (await api.get("/api/v1/sources")).status_code == 200  # the cookie works for API

        out = await api.post("/logout", headers=ORIGIN)
        assert out.status_code == 303 and out.headers["location"] == "/login"
        assert (await api.get("/api/v1/sources")).status_code == 401


async def test_login_redirect_stays_local(tmp_path: Path) -> None:
    holder = client_for(tmp_path, auth_enabled=True)
    async with holder as api:
        await holder.app.state.ctx.auth.create_user("alice", PASSWORD)
        for target, expected in [
            ("/check/1", "/check/1"),
            ("//evil.example/x", "/"),
            ("/\\evil.example", "/"),
            ("https://evil.example", "/"),
        ]:
            response = await api.post(
                "/login",
                data={"username": "alice", "password": PASSWORD, "next": target},
                headers=ORIGIN,
            )
            assert response.headers["location"] == expected, target
        page = (await api.get("/login", params={"next": "//evil.example"})).text
        assert 'name="next" value="/"' in page


async def test_login_is_rate_limited(tmp_path: Path) -> None:
    holder = client_for(tmp_path, auth_enabled=True)
    async with holder as api:
        await holder.app.state.ctx.auth.create_user("alice", PASSWORD)
        for _ in range(5):
            assert (await login(api, "alice", "wrong-password")).status_code == 401
        blocked = await login(api, "alice")  # even the right password waits now
        assert blocked.status_code == 429 and "Слишком много попыток" in blocked.text


async def test_private_checks_are_visible_to_their_author_only(tmp_path: Path) -> None:
    holder = client_for(tmp_path, auth_enabled=True)
    async with holder as api:
        auth: AuthRepo = holder.app.state.ctx.auth
        alice, bob = await bearer(auth, "alice"), await bearer(auth, "bob")
        body = {"input": TEXT, "private": True}
        private = (await api.post("/api/v1/check", json=body, headers=alice)).json()
        shared = (await api.post("/api/v1/check", json={"input": TEXT}, headers=alice)).json()
        for path in ("", "/stream", "/export"):
            assert (await api.get(private["status_url"] + path, headers=bob)).status_code == 404
        assert (await api.get(private["status_url"], headers=alice)).status_code == 200
        assert (await api.get(shared["status_url"], headers=bob)).status_code == 200  # team-wide


async def test_profile_tokens_and_password(tmp_path: Path) -> None:
    holder = client_for(tmp_path, auth_enabled=True)
    async with holder as api:
        auth: AuthRepo = holder.app.state.ctx.auth
        user_id = await auth.create_user("alice", PASSWORD)
        await login(api, "alice")
        assert "API-токены" in (await api.get("/profile")).text

        page = (await api.get("/profile")).text
        assert '<option value="90" selected>на 90 дней</option>' in page
        assert 'value="0"' not in page  # no endless tokens under the default limit
        bad = await api.post("/profile/tokens", data={"name": "x", "days": "999"}, headers=ORIGIN)
        assert bad.status_code == 400 and "срок действия токена недоступен" in bad.text
        created = await api.post(
            "/profile/tokens", data={"name": "скрипт", "days": "30"}, headers=ORIGIN
        )
        token = re.search(r"mti_[A-Za-z0-9_-]{20,}", created.text)
        assert token is not None and "второй раз он не будет показан" in created.text
        assert "Действует до" in created.text
        assert "mti_" not in (await api.get("/profile")).text  # shown once only
        headers = {"Authorization": f"Bearer {token.group()}"}
        assert (await api.get("/api/v1/sources", headers=headers)).status_code == 200
        [info] = await auth.list_tokens(user_id)
        await api.post(f"/profile/tokens/{info.id}/revoke", headers=ORIGIN)
        assert (await api.get("/api/v1/sources", headers=headers)).status_code == 401

        other = await auth.start_session(user_id)  # e.g. a second browser
        mismatch = await api.post(
            "/profile/password",
            data={"current": PASSWORD, "new": "new-long-password", "repeat": "different-one"},
            headers=ORIGIN,
        )
        assert mismatch.status_code == 400 and "не совпадают" in mismatch.text
        changed = await api.post(
            "/profile/password",
            data={"current": PASSWORD, "new": "new-long-password", "repeat": "new-long-password"},
            headers=ORIGIN,
        )
        assert changed.status_code == 200 and "Пароль изменён" in changed.text
        assert await auth.session_user(other) is None  # the other browser is logged out
        assert (await api.get("/profile")).status_code == 200  # this one stays


async def test_pages_without_auth_have_no_login(tmp_path: Path) -> None:
    async with client_for(tmp_path) as api:  # auth off
        assert (await api.get("/")).status_code == 200
        assert (await api.get("/login")).headers["location"] == "/"
        assert (await api.get("/profile")).headers["location"] == "/"


# --- CLI --------------------------------------------------------------------------------


def test_cli_user_management(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("MTI_DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path / 'cli.db'}")
    answers = iter([PASSWORD, PASSWORD, "new-long-password", "other"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))

    assert main(["user", "list"]) == 0
    assert "Пользователей нет" in capsys.readouterr().out
    assert main(["user", "add", "Alice", "--admin"]) == 0
    assert main(["user", "add", "bob", "--generate"]) == 0
    generated = re.search(r"Сгенерированный пароль: (\S+)", capsys.readouterr().out)
    assert generated is not None and len(generated.group(1)) >= 12
    assert main(["user", "add", "alice", "--generate"]) == 1  # exists
    assert "уже существует" in capsys.readouterr().err
    with pytest.raises(SystemExit, match="не совпадают"):
        main(["user", "passwd", "alice"])
    assert main(["user", "disable", "bob"]) == 0
    assert main(["user", "list"]) == 0
    listing = capsys.readouterr().out
    assert re.search(r"alice\s+admin\s+активен", listing)
    assert re.search(r"bob\s+analyst\s+отключён", listing)
    assert main(["user", "enable", "ghost"]) == 1


def test_templates_have_no_inline_styles_or_scripts() -> None:
    """The CSP (style-src/script-src 'self') would silently block them."""
    for template in files("majesticti.web").joinpath("templates").iterdir():
        text = template.read_text(encoding="utf-8")
        assert not re.search(r"\sstyle=|<script>|\son[a-z]+=", text), template.name
