"""IOC extraction from free text (TZ §4.1).

Pipeline: refang → find URLs (and mask them) → IPv6 → IPv4 → hashes → domains →
normalize → filter non-public / file-like → dedupe in order of appearance → apply limit.

Hosts inside extracted URLs are intentionally *not* emitted as separate domain/IP IOCs:
it would double the number of lookups and burn source quotas. The URL itself is checked.
"""

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from urllib.parse import urlsplit, urlunsplit

import idna
from pydantic import BaseModel, Field

from majesticti.core.models import Ioc, IocType, SkippedIoc, SkipReason

MAX_INPUT_BYTES = 1024 * 1024  # TZ F-IN-1
DEFAULT_MAX_IOCS = 100  # TZ F-IN-9


class InputTooLargeError(ValueError):
    pass


class ExtractionResult(BaseModel):
    iocs: list[Ioc] = Field(default_factory=list)
    skipped: list[SkippedIoc] = Field(default_factory=list)
    # host value → the URL it was taken from (only with url_hosts=True)
    from_url: dict[str, str] = Field(default_factory=dict)


# --- Refang (TZ F-IN-3) ------------------------------------------------------

_REFANG_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bhxxps(?=\s?\[?:)", re.IGNORECASE), "https"),
    (re.compile(r"\bhxxp(?=\s?\[?:)", re.IGNORECASE), "http"),
    (re.compile(r"\bfxp(?=\s?\[?:)", re.IGNORECASE), "ftp"),
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\s?[\[({]\s?(?:\.|dot)\s?[\])}]\s?", re.IGNORECASE), "."),
    (re.compile(r"\\\."), "."),
    (re.compile(r"[\[(]:[\])]"), ":"),
    (re.compile(r"\s?[\[(]\s?(?:@|at)\s?[\])]\s?", re.IGNORECASE), "@"),
    (re.compile(r"\[/\]"), "/"),
]


def refang(text: str) -> str:
    for pattern, replacement in _REFANG_RULES:
        text = pattern.sub(replacement, text)
    return text


def defang(value: str) -> str:
    """Make an indicator safe to display and paste (TZ F-UI-4, NF-S-7)."""
    value = re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE)
    value = re.sub(r"^ftp", "fxp", value, flags=re.IGNORECASE)
    return value.replace(".", "[.]")


# --- Patterns ----------------------------------------------------------------

_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`]+", re.IGNORECASE)
_URL_TRAILING = ".,;:!?'\">]}"

_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
_IPV6_RE = re.compile(
    r"(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}(?:[0-9a-f]{0,4}|\d{1,3}(?:\.\d{1,3}){3})(?![\w:])",
    re.IGNORECASE,
)
_HASH_RE = re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])", re.I)
_HASH_TYPES = {32: IocType.MD5, 40: IocType.SHA1, 64: IocType.SHA256}

_LABEL = r"[^\W_](?:[\w-]{0,61}[^\W_])?"
_TLD = r"(?:xn--[a-z0-9-]{1,59}|[^\W\d_]{2,63})"
_DOMAIN_RE = re.compile(rf"(?<![\w.-])(?:{_LABEL}\.)+{_TLD}(?![\w-]|\.[^\W_])", re.IGNORECASE)

# Real TLDs that are far more often file extensions in logs and reports (TZ F-IN-5).
# Applied to bare domains only: http://evil.zip/ is still a URL.
_FILE_LIKE_TLDS = frozenset({"zip", "mov", "py", "sh", "md", "so"})
# Not delegated in the public root but obviously meant as hostnames.
_INTERNAL_TLDS = frozenset(
    {"local", "lan", "corp", "internal", "home", "localdomain", "intranet", "private"}
    | {"test", "example", "invalid", "localhost"}  # RFC 2606 / RFC 6761
)
_RESERVED_SLDS = frozenset({"example.com", "example.net", "example.org"})
_SPECIAL_PUBLIC_TLDS = frozenset({"onion"})  # not in the IANA root, but a meaningful IOC


@cache
def _iana_tlds() -> frozenset[str]:
    text = files("majesticti.data").joinpath("tlds.txt").read_text(encoding="ascii")
    return frozenset(
        line.strip().lower() for line in text.splitlines() if line and not line.startswith("#")
    )


# --- Normalization -------------------------------------------------------------


class _SkipError(Exception):
    def __init__(self, reason: SkipReason, ioc_type: IocType, value: str) -> None:
        self.skipped = SkippedIoc(value=value, type=ioc_type, reason=reason)


_ASCII_HOST_RE = re.compile(r"[a-z0-9._-]+")


def _to_ascii_host(host: str) -> str | None:
    host = host.rstrip(".").lower()
    if not host or len(host) > 253:
        return None
    try:
        if host.isascii():
            if not _ASCII_HOST_RE.fullmatch(host):
                return None  # "a!b$c.com", "a|b.com": not a hostname
            if "xn--" in host:
                idna.decode(host)  # reject malformed punycode labels
            return host
        return idna.encode(host, uts46=True).decode("ascii")
    except (idna.IDNAError, UnicodeError):
        return None


def _check_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, as_type: IocType) -> None:
    if not ip.is_global or ip.is_multicast:
        raise _SkipError(SkipReason.NON_PUBLIC_IP, as_type, str(ip))


def _parse_ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _normalize_domain(raw: str, *, in_url: bool) -> Ioc | None:
    """Return a domain IOC, raise _SkipError, or return None if the text is not a domain at all."""
    host = _to_ascii_host(raw)
    if host is None:
        return None
    labels = host.split(".")
    tld = labels[-1]
    if len(labels) < 2:
        if in_url:
            raise _SkipError(SkipReason.NON_PUBLIC_DOMAIN, IocType.DOMAIN, host)
        return None
    if ".".join(labels[-2:]) in _RESERVED_SLDS or tld in _INTERNAL_TLDS:
        raise _SkipError(SkipReason.NON_PUBLIC_DOMAIN, IocType.DOMAIN, host)
    if tld not in _iana_tlds() and tld not in _SPECIAL_PUBLIC_TLDS:
        if in_url:
            raise _SkipError(SkipReason.NON_PUBLIC_DOMAIN, IocType.DOMAIN, host)
        return None  # "report.pdf", "config.json": not a domain
    if not in_url and tld in _FILE_LIKE_TLDS:
        raise _SkipError(SkipReason.FILE_EXTENSION_TLD, IocType.DOMAIN, host)
    return Ioc(value=host, type=IocType.DOMAIN)


def _strip_url_tail(url: str) -> str:
    """Drop trailing punctuation and unbalanced ")" (a URL in parentheses). One pass: the
    old version recounted brackets per character — quadratic, a 1 MB ")" tail took minutes
    and blocked the event loop for everyone."""
    opened, closed = url.count("("), url.count(")")
    end = len(url)
    while end:
        last = url[end - 1]
        if last in _URL_TRAILING:
            end -= 1
        elif last == ")" and opened < closed:
            end -= 1
            closed -= 1
        else:
            break
    return url[:end]


def _normalize_url(raw: str) -> Ioc | None:
    # Browsers (WHATWG) treat "\\" as "/" in http(s)/ftp URLs, Python's urlsplit does not:
    # for "https://evil.com\\@mail.google.com/x" it would report mail.google.com while the
    # browser goes to evil.com. Parse the way the browser will.
    raw = raw.replace("\\", "/")
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname
    if not host:
        return None
    ip = _parse_ip(host)
    if ip is not None:
        try:
            _check_public_ip(ip, IocType.URL)
        except _SkipError as exc:
            raise _SkipError(SkipReason.NON_PUBLIC_IP, IocType.URL, raw) from exc
        netloc = f"[{ip}]" if ip.version == 6 else str(ip)
    else:
        try:
            ascii_host = _normalize_domain(host, in_url=True)
        except _SkipError as exc:
            raise _SkipError(exc.skipped.reason, IocType.URL, raw) from exc
        if ascii_host is None:
            return None
        netloc = ascii_host.value
    if port is not None:
        netloc = f"{netloc}:{port}"
    # Credentials (user:pass@) and the fragment are dropped: the former must never be sent
    # to third-party sources, the latter never reaches the server anyway.
    value = urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, ""))
    return Ioc(value=value, type=IocType.URL)


# --- Extraction ----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Found:
    pos: int
    item: Ioc | SkippedIoc


def _mask(text: str, spans: list[tuple[int, int]]) -> str:
    """Blank out non-overlapping, ordered spans in one pass (positions are preserved)."""
    if not spans:
        return text
    parts: list[str] = []
    prev = 0
    for start, end in spans:
        parts.append(text[prev:start])
        parts.append(" " * (end - start))
        prev = end
    parts.append(text[prev:])
    return "".join(parts)


def _scan(text: str) -> Iterator[_Found]:
    spans: list[tuple[int, int]] = []
    for m in _URL_RE.finditer(text):
        raw = _strip_url_tail(m.group())
        try:
            ioc = _normalize_url(raw)
        except _SkipError as exc:
            yield _Found(m.start(), exc.skipped)
        else:
            if ioc is not None:
                yield _Found(m.start(), ioc)
        spans.append((m.start(), m.start() + len(raw)))
    text = _mask(text, spans)

    spans = []
    for m in _IPV6_RE.finditer(text):
        candidate = m.group()
        if ":" not in candidate.strip(":") or not any(c.isalnum() for c in candidate):
            continue
        ip = _parse_ip(candidate)
        if ip is None or ip.version != 6:
            continue
        spans.append((m.start(), m.end()))
        try:
            _check_public_ip(ip, IocType.IPV6)
        except _SkipError as exc:
            yield _Found(m.start(), exc.skipped)
        else:
            yield _Found(m.start(), Ioc(value=str(ip), type=IocType.IPV6))
    text = _mask(text, spans)

    for m in _IPV4_RE.finditer(text):
        ip = _parse_ip(m.group())
        if ip is None:
            continue
        try:
            _check_public_ip(ip, IocType.IPV4)
        except _SkipError as exc:
            yield _Found(m.start(), exc.skipped)
        else:
            yield _Found(m.start(), Ioc(value=str(ip), type=IocType.IPV4))

    for m in _HASH_RE.finditer(text):
        value = m.group().lower()
        if len(set(value)) == 1:  # 000…0, fff…f — placeholders, not hashes
            continue
        yield _Found(m.start(), Ioc(value=value, type=_HASH_TYPES[len(value)]))

    for m in _DOMAIN_RE.finditer(text):
        try:
            ioc = _normalize_domain(m.group(), in_url=False)
        except _SkipError as exc:
            yield _Found(m.start(), exc.skipped)
        else:
            if ioc is not None:
                yield _Found(m.start(), ioc)


def extract(
    text: str, *, max_iocs: int = DEFAULT_MAX_IOCS, url_hosts: bool = False
) -> ExtractionResult:
    """Extract, normalize and deduplicate IOCs from arbitrary text.

    With `url_hosts`, the host of every URL is checked too (placed right after its URL),
    unless the text already has it: a URL can be unknown while its domain is a known C2.
    Hosts follow the same rules (no private addresses, counted against `max_iocs`).
    """
    if len(text.encode("utf-8")) > MAX_INPUT_BYTES:
        raise InputTooLargeError(f"input exceeds {MAX_INPUT_BYTES} bytes")

    result = ExtractionResult()
    seen: set[tuple[str, IocType]] = set()
    for found in sorted(_scan(refang(text)), key=lambda f: f.pos):
        key = (found.item.value, found.item.type)
        if key in seen:
            continue
        seen.add(key)
        item = found.item
        if isinstance(item, SkippedIoc):
            result.skipped.append(item)
        elif len(result.iocs) < max_iocs:
            result.iocs.append(item)
        else:
            result.skipped.append(
                SkippedIoc(value=item.value, type=item.type, reason=SkipReason.LIMIT)
            )
    if url_hosts:
        _add_url_hosts(result, seen, max_iocs)
    return result


def _add_url_hosts(result: ExtractionResult, seen: set[tuple[str, IocType]], max_iocs: int) -> None:
    ordered: list[Ioc] = []
    for ioc in result.iocs:
        ordered.append(ioc)
        if ioc.type is not IocType.URL:
            continue
        host = urlsplit(ioc.value).hostname or ""
        # Same rules as typed-in text; private or file-like hosts are silently left out.
        for found in extract(host, max_iocs=1).iocs:
            key = (found.value, found.type)
            if key in seen:
                continue
            seen.add(key)
            if len(result.iocs) + len(result.from_url) < max_iocs:
                ordered.append(found)
                result.from_url[found.value] = ioc.value
            else:
                result.skipped.append(
                    SkippedIoc(value=found.value, type=found.type, reason=SkipReason.LIMIT)
                )
    result.iocs = ordered
