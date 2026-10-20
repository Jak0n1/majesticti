"""Team accounts (TZ F-AD-3, F-API-4): passwords, browser sessions, personal API tokens.

- Passwords: scrypt from the standard library, per-user salt, constant-time comparison.
- Sessions and API tokens are random secrets; the database keeps only their SHA-256, so a
  leaked database does not let anyone log in.
- Users are never deleted, only disabled (the history keeps its authors); disabling a user
  ends their sessions at once.
"""

import asyncio
import base64
import hashlib
import hmac
import secrets
import time
from collections.abc import Callable
from datetime import datetime, timedelta

from pydantic import BaseModel
from sqlalchemy import delete, select, update

from majesticti.core.cache import utcnow
from majesticti.db.models import ApiToken, User, UserSession
from majesticti.db.repo import Sessions

MIN_PASSWORD_LENGTH = 10
TOKEN_PREFIX = "mti_"  # noqa: S105 — a visible prefix of API tokens, not a secret
# Lifetimes offered when a token is created, days; 0 = no end date (only without a limit).
TOKEN_TERMS = (30, 90, 365)
DEFAULT_TOKEN_DAYS = 90
# OWASP-equivalent to N=2^17, p=1 at an eighth of the memory (16 MiB per hash): concurrent
# logins must fit the container's memory limit. Older hashes are upgraded on login.
_SCRYPT = {"n": 2**14, "r": 8, "p": 5}


class AuthError(Exception):
    """A user-facing problem: the message is shown as is."""


# --- secrets ----------------------------------------------------------------------------


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, dklen=32, **_SCRYPT)
    params = f"{_SCRYPT['n']}${_SCRYPT['r']}${_SCRYPT['p']}"
    encoded = f"{base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"
    return f"scrypt${params}${encoded}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest)
        actual = hashlib.scrypt(
            password.encode(),
            salt=base64.b64decode(salt),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
        )
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected)


def needs_rehash(stored: str) -> bool:
    return stored.split("$")[1:4] != [str(_SCRYPT[k]) for k in ("n", "r", "p")]


# ~0.1 s of CPU each: off the event loop, so a login does not stall every other request.
async def _hash(password: str) -> str:
    return await asyncio.to_thread(hash_password, password)


async def _verify(password: str, stored: str) -> bool:
    return await asyncio.to_thread(verify_password, password, stored)


# Verified when the username does not exist, so the response time does not reveal it.
_DUMMY_HASH = hash_password(secrets.token_hex(8))


def check_password_policy(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise AuthError(f"Пароль должен быть не короче {MIN_PASSWORD_LENGTH} символов")


def new_secret(prefix: str = "") -> str:
    return prefix + secrets.token_urlsafe(32)


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


# --- brute-force protection -----------------------------------------------------------


class LoginLimiter:
    """At most `max_failures` failed logins per key within `window` seconds.

    Keys are the username and the client address, so neither guessing one account from
    many addresses nor many accounts from one address works. In memory: one process.

    Memory is bounded: checking a key never stores it, keys are truncated, and the table is
    capped — otherwise anonymous logins with ever-new long usernames grow it without end.
    """

    MAX_KEY_LENGTH = 80
    MAX_KEYS = 10_000

    def __init__(
        self,
        max_failures: int = 5,
        window: float = 15 * 60,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max = max_failures
        self._window = window
        self._clock = clock
        self._failures: dict[str, list[float]] = {}

    def _recent(self, key: str) -> list[float]:
        """Failures of `key` inside the window. Never inserts a key."""
        key = key[: self.MAX_KEY_LENGTH]
        times = self._failures.get(key)
        if times is None:
            return []
        cutoff = self._clock() - self._window
        recent = [t for t in times if t > cutoff]
        if recent:
            self._failures[key] = recent
        else:
            del self._failures[key]
        return recent

    def _make_room(self) -> None:
        """Drop expired keys; if still full, the ones whose last failure is oldest."""
        cutoff = self._clock() - self._window
        for key in [k for k, times in self._failures.items() if times[-1] <= cutoff]:
            del self._failures[key]
        # Free 10% at once, so a flood does not sort the whole table on every failure.
        overflow = len(self._failures) - self.MAX_KEYS * 9 // 10
        if overflow > 0:
            oldest = sorted(self._failures, key=lambda k: self._failures[k][-1])[:overflow]
            for key in oldest:
                del self._failures[key]

    def retry_after(self, *keys: str) -> float:
        """Seconds until a new attempt is allowed; 0 if allowed now."""
        waits = [
            recent[0] + self._window - self._clock()
            for key in keys
            if len(recent := self._recent(key)) >= self._max
        ]
        return max(waits, default=0.0)

    def failed(self, *keys: str) -> None:
        for key in keys:
            key = key[: self.MAX_KEY_LENGTH]
            recent = self._recent(key)
            if not recent and len(self._failures) >= self.MAX_KEYS:
                self._make_room()
            self._failures[key] = [*recent, self._clock()]

    def succeeded(self, *keys: str) -> None:
        for key in keys:
            self._failures.pop(key[: self.MAX_KEY_LENGTH], None)


# --- repository ---------------------------------------------------------------------------


class CurrentUser(BaseModel):
    id: int
    username: str
    is_admin: bool


class UserInfo(CurrentUser):
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None


class TokenInfo(BaseModel):
    id: int
    name: str
    created_at: datetime
    last_used_at: datetime | None
    expires_at: datetime | None  # the effective end: its own date or the MTI_API_TOKEN_DAYS bound


def _normalize(username: str) -> str:
    name = username.strip().lower()
    if not name or len(name) > 64 or not all(c.isalnum() or c in "._-" for c in name):
        raise AuthError("Имя пользователя: латиница, цифры и . _ -, до 64 символов")
    return name


class AuthRepo:
    def __init__(
        self,
        sessions: Sessions,
        *,
        session_ttl: timedelta = timedelta(hours=12),
        token_days: int = 365,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._sessions = sessions
        self._ttl = session_ttl
        self._token_days = token_days  # 0 = no limit
        self._clock = clock

    # users

    async def create_user(self, username: str, password: str, *, is_admin: bool = False) -> int:
        name = _normalize(username)
        check_password_policy(password)
        password_hash = await _hash(password)
        async with self._sessions.begin() as session:
            if await session.scalar(select(User.id).where(User.username == name)) is not None:
                raise AuthError(f"Пользователь {name} уже существует")
            user = User(
                username=name,
                password_hash=password_hash,
                is_admin=is_admin,
                is_active=True,
                created_at=self._clock(),
            )
            session.add(user)
            await session.flush()
            return user.id

    async def list_users(self) -> list[UserInfo]:
        async with self._sessions() as session:
            users = await session.scalars(select(User).order_by(User.username))
            return [
                UserInfo(
                    id=u.id,
                    username=u.username,
                    is_admin=u.is_admin,
                    is_active=u.is_active,
                    created_at=u.created_at,
                    last_login_at=u.last_login_at,
                )
                for u in users
            ]

    async def count_users(self) -> int:
        return len(await self.list_users())

    async def _user(self, username: str) -> User:
        async with self._sessions() as session:
            user = await session.scalar(select(User).where(User.username == _normalize(username)))
        if user is None:
            raise AuthError(f"Пользователь {username} не найден")
        return user

    async def set_active(self, username: str, active: bool) -> None:
        user = await self._user(username)
        async with self._sessions.begin() as session:
            await session.execute(update(User).where(User.id == user.id).values(is_active=active))
            if not active:
                await session.execute(delete(UserSession).where(UserSession.user_id == user.id))
                await session.execute(delete(ApiToken).where(ApiToken.user_id == user.id))

    async def set_password(self, username: str, password: str) -> None:
        """Admin reset: also ends every session of the user."""
        check_password_policy(password)
        user = await self._user(username)
        password_hash = await _hash(password)
        async with self._sessions.begin() as session:
            await session.execute(
                update(User).where(User.id == user.id).values(password_hash=password_hash)
            )
            await session.execute(delete(UserSession).where(UserSession.user_id == user.id))
            # A reset usually means a suspected compromise: tokens go too.
            await session.execute(delete(ApiToken).where(ApiToken.user_id == user.id))

    async def change_password(self, user_id: int, current: str, new: str) -> None:
        """Self-service: needs the current password; API tokens are revoked (the caller
        ends the other sessions)."""
        async with self._sessions() as session:
            user = await session.get(User, user_id)
        if user is None or not await _verify(current, user.password_hash):
            raise AuthError("Текущий пароль неверен")
        check_password_policy(new)
        password_hash = await _hash(new)
        async with self._sessions.begin() as session:
            await session.execute(
                update(User).where(User.id == user_id).values(password_hash=password_hash)
            )
            await session.execute(delete(ApiToken).where(ApiToken.user_id == user_id))

    async def authenticate(self, username: str, password: str) -> CurrentUser | None:
        try:
            name = _normalize(username)
        except AuthError:
            name = ""
        async with self._sessions() as session:
            user = await session.scalar(select(User).where(User.username == name))
        if user is None:
            await _verify(password, _DUMMY_HASH)
            return None
        if not await _verify(password, user.password_hash) or not user.is_active:
            return None
        rehashed = await _hash(password) if needs_rehash(user.password_hash) else None
        async with self._sessions.begin() as session:
            await session.execute(
                update(User).where(User.id == user.id).values(last_login_at=self._clock())
            )
            if rehashed is not None:
                # Only if the hash is still the one just verified: a password changed
                # meanwhile must not be overwritten with the old one.
                await session.execute(
                    update(User)
                    .where(User.id == user.id, User.password_hash == user.password_hash)
                    .values(password_hash=rehashed)
                )
        return CurrentUser(id=user.id, username=user.username, is_admin=user.is_admin)

    # sessions

    async def start_session(self, user_id: int) -> str:
        token = new_secret()
        now = self._clock()
        async with self._sessions.begin() as session:
            # Opportunistic cleanup keeps the table small without a scheduler.
            await session.execute(delete(UserSession).where(UserSession.expires_at <= now))
            session.add(
                UserSession(
                    token_hash=digest(token),
                    user_id=user_id,
                    created_at=now,
                    expires_at=now + self._ttl,
                )
            )
        return token

    async def session_user(self, token: str) -> CurrentUser | None:
        """User of a valid session; sliding expiry, refreshed at most every few minutes."""
        now = self._clock()
        async with self._sessions() as session:
            row = (
                await session.execute(
                    select(UserSession, User)
                    .join(User, User.id == UserSession.user_id)
                    .where(UserSession.token_hash == digest(token))
                )
            ).first()
        if row is None:
            return None
        user_session, user = row
        if user_session.expires_at <= now or not user.is_active:
            return None
        if user_session.expires_at - now < self._ttl - timedelta(minutes=5):
            async with self._sessions.begin() as session:
                await session.execute(
                    update(UserSession)
                    .where(UserSession.token_hash == user_session.token_hash)
                    .values(expires_at=now + self._ttl)
                )
        return CurrentUser(id=user.id, username=user.username, is_admin=user.is_admin)

    async def end_session(self, token: str) -> None:
        async with self._sessions.begin() as session:
            await session.execute(
                delete(UserSession).where(UserSession.token_hash == digest(token))
            )

    async def end_other_sessions(self, user_id: int, keep: str | None) -> None:
        async with self._sessions.begin() as session:
            query = delete(UserSession).where(UserSession.user_id == user_id)
            if keep is not None:
                query = query.where(UserSession.token_hash != digest(keep))
            await session.execute(query)

    # API tokens

    def token_terms(self) -> list[int]:
        """Lifetimes a new token may get, days, shortest first; 0 means no end date."""
        limit = self._token_days
        if not limit:
            return [*TOKEN_TERMS, 0]
        return sorted({d for d in TOKEN_TERMS if d <= limit} | {limit})

    def default_token_days(self) -> int:
        terms = self.token_terms()
        return DEFAULT_TOKEN_DAYS if DEFAULT_TOKEN_DAYS in terms else max(terms)

    def _expiry(self, token: ApiToken) -> datetime | None:
        """Its own end date, cut to MTI_API_TOKEN_DAYS from creation: lowering the limit
        shortens tokens already issued, and tokens from before 0.7.3 get an end too."""
        ends = [token.expires_at] if token.expires_at else []
        if self._token_days:
            ends.append(token.created_at + timedelta(days=self._token_days))
        return min(ends, default=None)

    async def create_token(self, user_id: int, name: str, days: int | None = None) -> str:
        days = self.default_token_days() if days is None else days
        if days not in self.token_terms():
            raise AuthError("Такой срок действия токена недоступен")
        name = name.strip()[:100] or "токен"
        token = new_secret(TOKEN_PREFIX)
        now = self._clock()
        async with self._sessions.begin() as session:
            session.add(
                ApiToken(
                    user_id=user_id,
                    name=name,
                    token_hash=digest(token),
                    created_at=now,
                    expires_at=now + timedelta(days=days) if days else None,
                )
            )
        return token

    async def list_tokens(self, user_id: int) -> list[TokenInfo]:
        async with self._sessions() as session:
            tokens = await session.scalars(
                select(ApiToken).where(ApiToken.user_id == user_id).order_by(ApiToken.created_at)
            )
            return [
                TokenInfo(
                    id=t.id,
                    name=t.name,
                    created_at=t.created_at,
                    last_used_at=t.last_used_at,
                    expires_at=self._expiry(t),
                )
                for t in tokens
            ]

    async def revoke_token(self, user_id: int, token_id: int) -> None:
        async with self._sessions.begin() as session:
            await session.execute(
                delete(ApiToken).where(ApiToken.id == token_id, ApiToken.user_id == user_id)
            )

    async def token_user(self, token: str) -> CurrentUser | None:
        if not token.startswith(TOKEN_PREFIX):
            return None
        async with self._sessions() as session:
            row = (
                await session.execute(
                    select(ApiToken, User)
                    .join(User, User.id == ApiToken.user_id)
                    .where(ApiToken.token_hash == digest(token))
                )
            ).first()
        if row is None or not row[1].is_active:
            return None
        api_token, user = row
        now = self._clock()
        if (end := self._expiry(api_token)) is not None and now >= end:
            return None
        if api_token.last_used_at is None or now - api_token.last_used_at > timedelta(minutes=5):
            async with self._sessions.begin() as session:
                await session.execute(
                    update(ApiToken).where(ApiToken.id == api_token.id).values(last_used_at=now)
                )
        return CurrentUser(id=user.id, username=user.username, is_admin=user.is_admin)
