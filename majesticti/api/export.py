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
