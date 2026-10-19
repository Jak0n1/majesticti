"""Check export (TZ F-HS-5): CSV for spreadsheets, JSON for tools."""

import csv
import io

from majesticti.api.schemas import CheckState
from majesticti.core.models import CveInfo, SourceResult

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


def _enrichment(
    results: list[SourceResult], cve_info: dict[str, CveInfo] | None = None
) -> list[str]:
    """Sandboxes, ATT&CK techniques and CVEs of one IOC: context for the report, not a verdict."""
    cve_info = cve_info or {}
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
        or _enrichment(item.results)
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
            lines += _enrichment(item.results, state.cve_info)
    lines += [
        "",
        "_«Неизвестно» — объект не найден в источниках или нет подтверждения; это не означает, "
        "что он безопасен. Индикаторы приведены в обезвреженном виде._",
        "",
    ]
    return "\n".join(lines)
