"""MITRE ATT&CK Enterprise: what the malware families named by sources are known to do.

The offline bundle ships enterprise-attack.json (STIX 2.1 from MITRE's attack-stix-data, ~55 MB);
an administrator drops a newer release into MTI_REFERENCE_DIR by hand — ATT&CK is released about
twice a year and the portal never downloads it. A new version is parsed once into compact rows:
tactics in matrix order, techniques with their tactics, software (malware and tools) with the
techniques ATT&CK attributes to it, and lookup keys for names and aliases.

A family profile says what the family is known for, not what this sample did: context for the
analyst, never part of a verdict.
"""

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from majesticti.core.models import AttackFamily, AttackInfo, SourceResult

ATTACK_FILE = "enterprise-attack.json"
_HEAD_BYTES = 64 * 1024
# Malpedia-style names from ThreatFox: "win.agent_tesla", "elf.mirai", "js.clearfake".
_PLATFORM = re.compile(r"^(?:win|elf|osx|apk|ios|js|jar|ps1|py|vbs|php|asp|lnk)\.")
_VERSION_SUFFIX = re.compile(r"\s+v?\d+(?:\.\d+)*$")  # "LockBit 3.0" → "LockBit"
# Names abuse.ch uses that ATT&CK does not list as aliases.
_EXTRA_ALIASES = {"heodo": "emotet"}

Rows = list[dict[str, object]]


class AttackDataError(ValueError):
    """Not an ATT&CK Enterprise bundle."""


def family_key(name: str) -> str:
    """'AgentTesla', 'Agent Tesla', 'win.agent_tesla' → 'agenttesla'."""
    return re.sub(r"[^a-z0-9]", "", _PLATFORM.sub("", name.strip().lower()))


def family_names(results: Iterable[SourceResult]) -> list[str]:
    """Family names as the sources wrote them, sandboxes' included; first seen first."""
    names: dict[str, None] = {}
    for r in results:
        for name in [*r.families, *(s.family for s in r.sandboxes if s.family)]:
            if family_key(name):
                names.setdefault(name.strip())
    return list(names)


def attack_view(
    results: list[SourceResult], attack: AttackInfo | None
) -> tuple[list[AttackFamily], list[str], list[str]]:
    """For one IOC: the families ATT&CK describes, the techniques sources tie to the IOC (OTX),
    and the techniques of those families."""
    known = attack.families if attack else {}
    families = list({f.id: f for n in family_names(results) if (f := known.get(n))}.values())
    observed = list(dict.fromkeys(t.id for r in results for t in r.techniques))
    profile = list(dict.fromkeys(t for f in families for t in f.techniques))
    return families, observed, profile


def _external_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return str(ref["external_id"])
    return None


def _live(obj: dict[str, Any]) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def _version(modified: object, number: object) -> str:
    # "2026-10-13 v20.0": the date first, so versions order as text like the other feeds.
    if not modified or not number:
        raise AttackDataError("нет версии в описании коллекции")
    return f"{str(modified)[:10]} v{number}"


def parse_attack(text: str) -> tuple[str, Rows]:
    try:
        objects = json.loads(text)["objects"]
        collection = next(o for o in objects if o.get("type") == "x-mitre-collection")
        matrix = next(o for o in objects if o.get("type") == "x-mitre-matrix")
    except (ValueError, KeyError, TypeError, AttributeError, StopIteration) as exc:
        raise AttackDataError(f"не набор MITRE ATT&CK: {exc!r}") from exc
    version = _version(collection.get("modified"), collection.get("x_mitre_version"))
    live = {o.get("id"): o for o in objects if isinstance(o, dict) and _live(o)}

    rows: Rows = []
    for position, ref in enumerate(matrix.get("tactic_refs") or []):
        if (tactic := live.get(ref)) and (short := tactic.get("x_mitre_shortname")):
            rows.append(
                {
                    "key": f"tactic:{short}",
                    "kind": "tactic",
                    "name": tactic.get("name"),
                    "data": {"id": _external_id(tactic), "position": position},
                }
            )
    techniques: dict[str, str] = {}  # STIX id → T1059.001
    for o in live.values():
        if o.get("type") == "attack-pattern" and (tid := _external_id(o)):
            techniques[o["id"]] = tid
            tactics = [
                p["phase_name"]
                for p in o.get("kill_chain_phases") or []
                if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")
            ]
            rows.append(
                {
                    "key": f"technique:{tid}",
                    "kind": "technique",
                    "name": o.get("name"),
                    "data": {"tactics": tactics},
                }
            )
    if not techniques:
        raise AttackDataError("в наборе нет техник")

    uses: dict[str, set[str]] = {}
    for o in live.values():
        if (
            o.get("type") == "relationship"
            and o.get("relationship_type") == "uses"
            and o.get("target_ref") in techniques
        ):
            uses.setdefault(str(o.get("source_ref")), set()).add(techniques[o["target_ref"]])

    # Sorted by name, so "LockBit" alone resolves to the newest version ATT&CK describes.
    software = sorted(
        (
            (sid, o)
            for o in live.values()
            if o.get("type") in ("malware", "tool") and o["id"] in uses and (sid := _external_id(o))
        ),
        key=lambda item: str(item[1].get("name")),
    )
    names: dict[str, str] = {}  # family key → software id: names win over aliases
    newest: dict[str, str] = {}
    for sid, o in software:
        name = str(o.get("name"))
        aliases = [str(a) for a in o.get("x_mitre_aliases") or [] if a != name]
        rows.append(
            {
                "key": f"software:{sid}",
                "kind": "software",
                "name": name,
                "data": {"aliases": aliases, "techniques": sorted(uses[o["id"]])},
            }
        )
        names.setdefault(family_key(name), sid)
        if (base := _VERSION_SUFFIX.sub("", name)) != name:
            newest[family_key(base)] = sid
    for sid, o in software:
        for alias in o.get("x_mitre_aliases") or []:
            names.setdefault(family_key(str(alias)), sid)
    for key, sid in newest.items():
        names.setdefault(key, sid)
    for extra, target in _EXTRA_ALIASES.items():
        if target in names:
            names.setdefault(extra, names[target])
    rows += [
        {"key": f"name:{key}", "kind": "name", "name": None, "data": {"software": sid}}
        for key, sid in names.items()
        if key
    ]
    return version, rows


def peek_attack(path: Path) -> str | None:
    """The version from the collection object at the top of the file, without parsing 55 MB;
    None when the file is laid out differently (then it has to be read whole)."""
    with path.open("rb") as f:
        head = f.read(_HEAD_BYTES).decode("utf-8", errors="replace")
    header = head.split('"x_mitre_contents"', 1)[0]
    number = re.search(r'"x_mitre_version"\s*:\s*"([^"]+)"', header)
    modified = re.search(r'"modified"\s*:\s*"([^"]+)"', header)
    if '"x-mitre-collection"' in header and number and modified:
        return _version(modified.group(1), number.group(1))
    return None
