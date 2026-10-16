"""Command-line entry point (`mti`). Full CLI is planned for v1.0 (TZ F-API-3)."""

import argparse

from majesticti import __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mti", description="MajesticTI command-line client")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.parse_args(argv)
    parser.print_help()
    return 0
