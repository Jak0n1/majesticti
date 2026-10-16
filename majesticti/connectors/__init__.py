"""Source connectors. Every non-abstract Connector subclass in this package is discovered."""

import importlib
import inspect
import pkgutil
from collections.abc import Iterable

from majesticti.config import Settings
from majesticti.connectors.base import Connector


def discover() -> list[type[Connector]]:
    found: dict[str, type[Connector]] = {}
    for module_info in pkgutil.iter_modules(__path__, prefix=f"{__name__}."):
        module = importlib.import_module(module_info.name)
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if (
                issubclass(cls, Connector)
                and cls.__module__ == module.__name__
                and not inspect.isabstract(cls)
            ):
                if cls.name in found:
                    raise RuntimeError(f"duplicate connector name {cls.name!r}")
                found[cls.name] = cls
    return [found[name] for name in sorted(found)]


def build_connectors(
    settings: Settings, classes: Iterable[type[Connector]] | None = None
) -> list[Connector]:
    """Instantiate connectors with keys from settings. Unconfigured ones are included too,
    so the settings page can show "key not set"; the orchestrator skips them."""
    connectors: list[Connector] = []
    for cls in discover() if classes is None else classes:
        if cls.name in settings.disabled_sources:
            continue
        secret = getattr(settings, cls.key_setting) if cls.key_setting else None
        limit = getattr(settings, cls.daily_limit_setting) if cls.daily_limit_setting else None
        connectors.append(
            cls(api_key=secret.get_secret_value() if secret else None, daily_limit=limit)
        )
    return connectors
