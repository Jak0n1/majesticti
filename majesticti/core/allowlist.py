"""User allowlist (TZ F-VD-4, F-VD-8).

The only way an IOC gets the aggregate verdict `benign`. MajesticTI ships with an empty
allowlist on purpose: allowlisting popular services by default would hide phishing hosted
on them (docs.google.com, *.github.io, ...).

YAML format:
    domains: [corp.example.ru]   # suffix match: also covers sub.corp.example.ru
    networks: [203.0.113.0/24]
    hashes: [<md5|sha1|sha256>]
"""

import ipaddress
from pathlib import Path
from typing import Self
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, Field, field_validator

from majesticti.core.models import Ioc, IocType

type _Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class Allowlist(BaseModel):
    domains: frozenset[str] = Field(default_factory=frozenset)
    networks: tuple[_Network, ...] = ()
    hashes: frozenset[str] = Field(default_factory=frozenset)

    @field_validator("domains", "hashes", mode="before")
    @classmethod
    def _lower(cls, v: object) -> object:
        if isinstance(v, (list, set, frozenset, tuple)):
            return frozenset(str(x).strip().lower().rstrip(".") for x in v)
        return v

    @field_validator("networks", mode="before")
    @classmethod
    def _networks(cls, v: object) -> object:
        if isinstance(v, (list, tuple)):
            return tuple(ipaddress.ip_network(str(x), strict=False) for x in v)
        return v

    @classmethod
    def from_yaml(cls, path: Path) -> Self:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return cls.model_validate(data)

    def _domain_match(self, host: str) -> bool:
        labels = host.lower().rstrip(".").split(".")
        return any(".".join(labels[i:]) in self.domains for i in range(len(labels)))

    def _ip_match(self, value: str) -> bool:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return False
        return any(ip.version == net.version and ip in net for net in self.networks)

    def contains(self, ioc: Ioc) -> bool:
        if ioc.type.is_hash:
            return ioc.value in self.hashes
        if ioc.type.is_ip:
            return self._ip_match(ioc.value)
        if ioc.type is IocType.DOMAIN:
            return self._domain_match(ioc.value)
        if ioc.type is IocType.URL:
            host = urlsplit(ioc.value).hostname or ""
            return self._ip_match(host) or self._domain_match(host)
        return False  # pragma: no cover - exhaustive over IocType
