"""Command-line entry point (`mti`). Full CLI client is planned for v1.0 (TZ F-API-3)."""

import argparse
import asyncio
import getpass
import secrets
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from majesticti import __version__

if TYPE_CHECKING:
    from majesticti.config import Settings


def _warn_if_no_keys(settings: "Settings") -> None:
    """.env is read from the current directory: started elsewhere, all keys silently vanish."""
    if Path(".env").is_file() or settings.secret_values():
        return
    print(
        f"Внимание: в текущем каталоге ({Path.cwd()}) нет файла .env, и ключи источников\n"
        "(MTI_ABUSECH_KEY, MTI_OPENTIP_KEY, MTI_OTX_KEY) не заданы: abuse.ch, OpenTIP и OTX\n"
        "работать не будут. База с учётками (./data) тоже ищется в текущем каталоге.\n"
        "Запустите mti serve из каталога с .env.",
        file=sys.stderr,
    )


def _serve(args: argparse.Namespace) -> int:
    # Imported here so `mti --version` stays fast.
    import uvicorn

    from majesticti.config import Settings

    settings = Settings()
    _warn_if_no_keys(settings)
    uvicorn.run(
        "majesticti.api:create_app",
        factory=True,
        host=args.host or settings.host,
        port=args.port or settings.port,
        log_level=settings.log_level.lower(),
        # Behind Caddy: real client IP (login limits) and https (Secure cookies).
        proxy_headers=True,
        forwarded_allow_ips=settings.trusted_proxies,
    )
    return 0


# --- users ------------------------------------------------------------------------------


def _read_password(generate: bool) -> str:
    """Never from argv: it would end up in shell history and `ps`."""
    if generate:
        password = secrets.token_urlsafe(12)
        print(f"Сгенерированный пароль: {password}")
        print("Передайте его пользователю; сменить его можно на странице «Профиль».")
        return password
    password = getpass.getpass("Пароль (не короче 10 символов): ")
    if getpass.getpass("Ещё раз: ") != password:
        raise SystemExit("Пароли не совпадают")
    return password


async def _users(args: argparse.Namespace) -> int:
    from majesticti.auth import AuthError, AuthRepo
    from majesticti.config import Settings
    from majesticti.db.engine import make_engine, make_sessionmaker, upgrade

    settings = Settings()
    await upgrade(settings.database_url)
    engine = make_engine(settings.database_url)
    auth = AuthRepo(make_sessionmaker(engine))
    try:
        if args.action == "list":
            users = await auth.list_users()
            if not users:
                print("Пользователей нет. Создайте: mti user add <имя> --admin")
            for u in users:
                role = "admin" if u.is_admin else "analyst"
                state = "активен" if u.is_active else "отключён"
                last = u.last_login_at.strftime("%Y-%m-%d %H:%M UTC") if u.last_login_at else "—"
                print(f"{u.username:24} {role:8} {state:9} последний вход: {last}")
        elif args.action == "add":
            await auth.create_user(
                args.username, _read_password(args.generate), is_admin=args.admin
            )
            print(f"Пользователь {args.username.lower()} создан")
        elif args.action == "passwd":
            await auth.set_password(args.username, _read_password(args.generate))
            print("Пароль изменён: все сеансы пользователя завершены, API-токены отозваны")
        elif args.action in ("disable", "enable"):
            await auth.set_active(args.username, args.action == "enable")
            print(
                "Учётка включена"
                if args.action == "enable"
                else "Учётка отключена, сеансы и API-токены удалены"
            )
    except AuthError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1
    finally:
        await engine.dispose()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mti", description="MajesticTI command-line client")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command")

    serve = commands.add_parser("serve", help="run the web server (settings from .env)")
    serve.add_argument("--host", help="override MTI_HOST (default 127.0.0.1)")
    serve.add_argument("--port", type=int, help="override MTI_PORT (default 8000)")
    serve.set_defaults(handler=_serve)

    user = commands.add_parser("user", help="manage team accounts")
    actions = user.add_subparsers(dest="action", required=True)
    add = actions.add_parser("add", help="create a user (asks for the password)")
    add.add_argument("username")
    add.add_argument("--admin", action="store_true", help="administrator")
    add.add_argument("--generate", action="store_true", help="generate and print a password")
    actions.add_parser("list", help="list users")
    passwd = actions.add_parser(
        "passwd", help="reset a password; ends the user's sessions and revokes API tokens"
    )
    passwd.add_argument("username")
    passwd.add_argument("--generate", action="store_true", help="generate and print a password")
    for action, text in (
        ("disable", "disable (sessions and tokens are removed)"),
        ("enable", "enable"),
    ):
        actions.add_parser(action, help=text).add_argument("username")
    user.set_defaults(handler=lambda a: asyncio.run(_users(a)))

    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    result: int = args.handler(args)
    return result
