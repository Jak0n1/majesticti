"""MajesticTI — self-hosted single-pane IOC lookup portal."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("majesticti")
except PackageNotFoundError:  # pragma: no cover - running from a source tree without install
    __version__ = "0.0.0"
