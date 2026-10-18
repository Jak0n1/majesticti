"""Command-line entry point (`mti`). Full CLI client is planned for v1.0 (TZ F-API-3)."""

import argparse

from majesticti import __version__


def _serve(args: argparse.Namespace) -> int:
    # Imported here so `mti --version` stays fast.
    import uvicorn

    from majesticti.config import Settings

    settings = Settings()
    uvicorn.run(
        "majesticti.api:create_app",
        factory=True,
        host=args.host or settings.host,
        port=args.port or settings.port,
        log_level=settings.log_level.lower(),
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mti", description="MajesticTI command-line client")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command")
    serve = commands.add_parser("serve", help="run the web server (settings from .env)")
    serve.add_argument("--host", help="override MTI_HOST (default 127.0.0.1)")
    serve.add_argument("--port", type=int, help="override MTI_PORT (default 8000)")
    serve.set_defaults(handler=_serve)
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    result: int = args.handler(args)
    return result
