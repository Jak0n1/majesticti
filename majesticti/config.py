"""Runtime settings from environment / .env (TZ F-AD-1). API keys never live in the database."""

from pathlib import Path
from typing import Annotated

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="MTI_",
        env_file=".env",
        env_file_encoding="utf-8",
        env_ignore_empty=True,  # "MTI_OTX_KEY=" means "not set", not an empty key
        extra="ignore",
    )

    # Server
    host: str = "127.0.0.1"  # TZ NF-S-1: localhost by default
    port: int = 8000
    # Host headers the server answers to (DNS-rebinding protection). Add your domain when
    # publishing behind a reverse proxy; "*" disables the check.
    allowed_hosts: Annotated[frozenset[str], NoDecode] = frozenset({"127.0.0.1", "localhost"})
    # Reverse proxies whose X-Forwarded-* headers are trusted (client IP, https). In the
    # server compose file only Caddy can reach the app, so it is set to "*" there.
    trusted_proxies: str = "127.0.0.1"

    # Users (TZ F-AD-3). Accounts are managed with `mti user …`. Turning auth off is meant
    # for a single analyst on localhost only.
    auth_enabled: bool = True
    # Swagger UI at /docs loads its scripts from a CDN without a CSP: off unless needed.
    api_docs: bool = False
    session_hours: int = Field(default=12, ge=1, le=24 * 30)  # idle timeout
    # Longest life of a personal API token, days from its creation; it applies to tokens
    # already issued too. 0 = no limit (tokens without an end date can then be created).
    api_token_days: int = Field(default=365, ge=0, le=3650)
    database_url: str = "sqlite+aiosqlite:///./data/majesticti.db"
    log_level: str = "INFO"

    # Checks
    max_iocs_per_check: int = Field(default=100, ge=1, le=10_000)
    source_timeout: float = Field(default=10.0, gt=0)
    history_enabled: bool = True
    history_days: int = Field(default=90, ge=0)  # checks older than this are deleted; 0 = keep
    # Check the host of every URL too (one more lookup per URL in each source)
    check_url_hosts: bool = True
    allowlist_path: Path | None = None
    proxy: str | None = None  # outgoing HTTP(S) proxy for all sources (TZ F-EN-8)
    disabled_sources: Annotated[frozenset[str], NoDecode] = frozenset()  # "crtsh,rdap"

    # CVE reference data (CISA KEV, FIRST EPSS): files in this folder are loaded when newer;
    # with reference_update they are also downloaded once a day.
    reference_dir: Path | None = Path("data/reference")
    reference_update: bool = True

    # Source API keys (BYO-keys)
    abusech_key: SecretStr | None = None
    opentip_key: SecretStr | None = None
    opentip_daily_limit: int | None = Field(default=None, ge=0)
    otx_key: SecretStr | None = None

    @field_validator("disabled_sources", "allowed_hosts", mode="before")
    @classmethod
    def _split_csv(cls, v: object) -> object:
        if isinstance(v, str):
            return frozenset(s.strip().lower() for s in v.split(",") if s.strip())
        return v

    def secret_values(self) -> list[str]:
        """All configured secrets — used to scrub logs and recorded fixtures."""
        secrets = (self.abusech_key, self.opentip_key, self.otx_key)
        return [s.get_secret_value() for s in secrets if s is not None]
