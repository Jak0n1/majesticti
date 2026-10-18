"""Check export (TZ F-HS-5): CSV for spreadsheets, JSON for tools."""

import csv
import io

from majesticti.api.schemas import CheckState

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
    lines += [
        "",
        "_«Неизвестно» — объект не найден в источниках или нет подтверждения; это не означает, "
        "что он безопасен. Индикаторы приведены в обезвреженном виде._",
        "",
    ]
    return "\n".join(lines)
