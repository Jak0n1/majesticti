"""Check export (TZ F-HS-5): CSV for spreadsheets, JSON for tools, Markdown for reports,
a layer for MITRE ATT&CK Navigator."""

import csv
import io
import json
import re

from majesticti.api.schemas import CheckState, IocState
from majesticti.attack import attack_view
from majesticti.core.models import AttackInfo, CveInfo, SourceResult

# Spreadsheets treat these leading characters as a formula. Source summaries are
# third-party text, so a cell like "=HYPERLINK(...)" must not become live (CSV injection).
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: object) -> str:
    text = "" if value is None else str(value)
    return f"'{text}" if text.startswith(_FORMULA_PREFIXES) else text


def to_csv(state: CheckState) -> str:
    """One row per IOC, one column per source. `;` and a BOM so Excel in a Russian locale
    opens it as a table straight away."""
    sources = sorted({r.source for item in state.iocs for r in item.results})
    out = io.StringIO()
    out.write("﻿")
    writer = csv.writer(out, delimiter=";", lineterminator="\r\n")
    writer.writerow(
        [
            "ioc",
            "ioc_defanged",
            "type",
            "verdict",
            "conflict",
            "malicious_sources",
            "suspicious_sources",
            *sources,
        ]
    )
    for item in state.iocs:
        by_source = {r.source: r for r in item.results}
        writer.writerow(
            _cell(v)
            for v in [
                item.ioc.value,
                item.defanged,
                item.ioc.type.value,
                item.aggregate.verdict.value,
                "yes" if item.aggregate.conflict else "",
                ",".join(item.aggregate.malicious_sources),
                ",".join(item.aggregate.suspicious_sources),
                *(
                    f"{by_source[s].verdict.value}: {by_source[s].summary}"
                    if s in by_source
                    else ""
                    for s in sources
                ),
            ]
        )
    return out.getvalue()


def to_json(state: CheckState) -> str:
    return state.model_dump_json(
        indent=1, exclude={"iocs": {"__all__": {"results": {"__all__": {"raw"}}}}}
    )


_AGG = {"malicious": "🔴 вредоносный", "unknown": "⚪ неизвестно", "benign": "🟢 чистый"}
_SRC = {
    "malicious": "вредоносный",
    "suspicious": "подозрительный",
    "benign": "чистый",
    "unrated": "без категории",
}


def _md(text: object) -> str:
    """Safe inside a table cell: no pipes, no line breaks, no markup from source text."""
    value = "" if text is None else str(text)
    for char in "\\`*_[]<>|":
        value = value.replace(char, f"\\{char}")
    return " ".join(value.split())


def _code(value: str) -> str:
    return "`" + value.replace("`", "'") + "`"


def epss_text(epss: float) -> str:
    """0.02795 → "2,8%", 0.86 → "86%", 0.0004 → "<0,1%" (Russian decimal comma)."""
    percent = epss * 100
    if percent < 0.1:
        return "<0,1%"
    return f"{percent:.0f}%" if percent >= 10 else f"{percent:.1f}%".replace(".", ",")


def _cve_text(cve: str, info: CveInfo | None) -> str:
    notes = []
    if info is not None and info.kev:
        notes.append("KEV, вымогатели" if info.kev_ransomware else "KEV")
    if info is not None and info.epss is not None:
        notes.append(f"EPSS {epss_text(info.epss)}")
    return _md(cve) + (f" ({', '.join(notes)})" if notes else "")


def _cve_rank(cve: str, cve_info: dict[str, CveInfo]) -> tuple[bool, float, str]:
    info = cve_info.get(cve)
    return (not (info and info.kev), -(info.epss or 0) if info else 0.0, cve)


def _family_text(attack: AttackInfo, techniques: list[str]) -> str:
    """Technique counts by tactic in matrix order: "Credential Access 8, Collection 6"."""
    counts = {t.shortname: 0 for t in attack.tactics}
    for tid in techniques:
        for tactic in attack.techniques[tid].tactics if tid in attack.techniques else []:
            counts[tactic] = counts.get(tactic, 0) + 1
    names = {t.shortname: t.name for t in attack.tactics}
    return ", ".join(f"{_md(names.get(k, k))} {n}" for k, n in counts.items() if n)


def _enrichment(
    results: list[SourceResult],
    cve_info: dict[str, CveInfo] | None = None,
    attack: AttackInfo | None = None,
) -> list[str]:
    """Sandboxes, ATT&CK techniques and CVEs of one IOC: context for the report, not a verdict."""
    cve_info = cve_info or {}
    families, _, _ = attack_view(results, attack)
    # A sandbox with neither a verdict nor its own words (only a report link) says nothing here.
    sandboxes = [
        s
        for r in results
        for s in r.sandboxes
        if s.verdict.value in _SRC and (s.verdict.value != "unrated" or s.label)
    ]
    techniques = list(dict.fromkeys(t.id for r in results for t in r.techniques))
    cves = list(dict.fromkeys(c for r in results for c in r.cves))
    lines = []
    if sandboxes:
        shown = ", ".join(
            f"{_md(s.service)} — {_SRC[s.verdict.value]}"
            + (f" ({_md(s.label)})" if s.label else "")
            for s in sandboxes
        )
        lines.append(f"  - Песочницы: {shown}")
    if techniques:
        lines.append(f"  - MITRE ATT&CK: {', '.join(_md(t) for t in techniques)}")
    if attack is not None:
        for family in families:
            lines.append(
                f"  - Семейство по MITRE ATT&CK: {_md(family.name)} ({_md(family.id)}), "
                f"техник: {len(family.techniques)} — {_family_text(attack, family.techniques)} "
                "_(профиль семейства, а не наблюдение в этом образце)_"
            )
    if cves:
        cves.sort(key=lambda c: _cve_rank(c, cve_info))
        lines.append(f"  - CVE: {', '.join(_cve_text(c, cve_info.get(c)) for c in cves)}")
    return lines


def to_markdown(state: CheckState, titles: dict[str, str]) -> str:
    """For pasting into an incident report (TZ F-HS-5): summary, table, details."""

    def title(name: str) -> str:
        return titles.get(name, name)

    counts = {"malicious": 0, "signals": 0, "unknown": 0, "benign": 0}
    for item in state.iocs:
        verdict = item.aggregate.verdict.value
        if verdict == "unknown" and item.aggregate.suspicious_sources:
            verdict = "signals"
        counts[verdict] += 1

    meta = [state.created_at.strftime("%d.%m.%Y %H:%M UTC")]
    if state.case_tag:
        meta.append(f"дело {_md(state.case_tag)}")
    if state.username:
        meta.append(f"проверял {_md(state.username)}")
    lines = [
        f"### Проверка индикаторов: {len(state.iocs)}",
        "",
        " · ".join(meta),
        "",
        (
            f"**Итог:** вредоносных — {counts['malicious']}, "
            f"неизвестных с подозрительными сигналами — {counts['signals']}, "
            f"неизвестных — {counts['unknown']}, чистых (allowlist) — {counts['benign']}."
        ),
        "",
        "| Индикатор | Тип | Вердикт | Вредоносный по данным | Подозрительные сигналы |",
        "|---|---|---|---|---|",
    ]
    for item in state.iocs:
        agg = item.aggregate
        lines.append(
            "| "
            + " | ".join(
                [
                    _code(item.defanged),
                    item.ioc.type.value,
                    _AGG[agg.verdict.value] + (" ⚠ противоречие" if agg.conflict else ""),
                    ", ".join(_md(title(s)) for s in agg.malicious_sources) or "—",
                    ", ".join(_md(title(s)) for s in agg.suspicious_sources) or "—",
                ]
            )
            + " |"
        )

    details = [
        item
        for item in state.iocs
        if any(r.verdict.value in ("malicious", "suspicious") for r in item.results)
        or _enrichment(item.results, attack=state.attack)
    ]
    if details:
        lines += ["", "**Детали**", ""]
        for item in details:
            lines.append(f"- {_code(item.defanged)}")
            for r in item.results:
                if r.verdict.value in _SRC:
                    lines.append(
                        f"  - {_md(title(r.source))}: {_SRC[r.verdict.value]} — {_md(r.summary)}"
                    )
            lines += _enrichment(item.results, state.cve_info, state.attack)
    lines += [
        "",
        "_«Неизвестно» — объект не найден в источниках или нет подтверждения; это не означает, "
        "что он безопасен. Индикаторы приведены в обезвреженном виде._",
        "",
    ]
    return "\n".join(lines)


# ATT&CK Navigator layer format: github.com/mitre-attack/attack-navigator, layers/spec/v4.5
NAVIGATOR_LAYER = "4.5"
NAVIGATOR_APP = "5.3.2"  # the release current at writing; any >= 4.9.0 reads 4.5
_OBSERVED = "#e8590c"  # a source ties the technique to the IOC (OTX pulses)
_PROFILE = "#ffc078"  # the family is known for it (ATT&CK)
_MAX_LAYER_IOCS = 20


def to_navigator(state: CheckState, items: list[IocState]) -> str | None:
    """A layer of the IOCs' techniques, coloured by origin; None when there are none."""
    comments: dict[str, list[str]] = {}
    observed: set[str] = set()
    families: dict[str, str] = {}
    for item in items:
        found, seen, _ = attack_view(item.results, state.attack)
        for tid in seen:
            observed.add(tid)
            comments.setdefault(tid, []).append("источник связывает с индикатором")
        for family in found:
            families[family.id] = f"{family.name} ({family.id})"
            for tid in family.techniques:
                comments.setdefault(tid, []).append(f"{family.name} ({family.id})")
    if not comments:
        return None

    single = len(items) == 1
    version = state.attack.version if state.attack else None
    major = re.search(r"v(\d+)", version or "")
    metadata = [{"name": "Индикатор", "value": i.defanged[:200]} for i in items[:_MAX_LAYER_IOCS]]
    if len(items) > _MAX_LAYER_IOCS:
        metadata.append({"name": "Индикатор", "value": f"и ещё {len(items) - _MAX_LAYER_IOCS}"})
    if families:
        metadata.append({"name": "Семейства", "value": ", ".join(families.values())})
    if version:
        metadata.append({"name": "ATT&CK", "value": version})
    techniques = [
        {
            "techniqueID": tid,
            "score": len(dict.fromkeys(notes)),
            "color": _OBSERVED if tid in observed else _PROFILE,
            "comment": "; ".join(dict.fromkeys(notes)),
            "enabled": True,
        }
        for tid, notes in sorted(comments.items())
    ]
    layer = {
        "name": f"MajesticTI: {items[0].defanged[:120]}"
        if single
        else f"MajesticTI: проверка {state.id[:8]}",
        "versions": {
            **({"attack": major.group(1)} if major else {}),
            "navigator": NAVIGATOR_APP,
            "layer": NAVIGATOR_LAYER,
        },
        "domain": "enterprise-attack",
        "description": (
            f"MajesticTI, проверка от {state.created_at.strftime('%d.%m.%Y %H:%M UTC')}. "
            "Тёмно-оранжевые — техники, которые источники связывают с индикатором; светлые — "
            "из профиля семейства в MITRE ATT&CK, а не наблюдение в этом образце."
        ),
        "layout": {
            "layout": "side",
            "showID": True,
            "showName": True,
            "expandedSubtechniques": "annotated",
        },
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffffff", _OBSERVED],
            "minValue": 0,
            "maxValue": max(len(set(notes)) for notes in comments.values()),
        },
        "legendItems": [
            {"label": "Источник связывает с индикатором", "color": _OBSERVED},
            {"label": "Профиль семейства (ATT&CK)", "color": _PROFILE},
        ],
        "metadata": metadata,
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }
    return json.dumps(layer, ensure_ascii=False, indent=1)
