"""Corpus-level quality gate for IOC extraction (TZ §10, criterion 2)."""

from pathlib import Path
from typing import Any

import pytest
import yaml

from majesticti.core.extract import extract

CORPUS: list[dict[str, Any]] = yaml.safe_load(
    (Path(__file__).parent / "corpus" / "extraction.yaml").read_text(encoding="utf-8")
)
MIN_PRECISION = 0.95
MIN_RECALL = 0.95


def _expected(case: dict[str, Any]) -> set[tuple[str, str]]:
    pairs = (entry.split(" ", 1) for entry in case.get("iocs") or [])
    return {(t, v) for t, v in pairs}


def _actual(case: dict[str, Any]) -> set[tuple[str, str]]:
    return {(i.type.value, i.value) for i in extract(case["text"]).iocs}


def test_corpus_is_large_enough() -> None:
    assert len(CORPUS) >= 50


def test_corpus_precision_and_recall() -> None:
    tp = fp = fn = 0
    misses: list[str] = []
    for case in CORPUS:
        expected, actual = _expected(case), _actual(case)
        tp += len(expected & actual)
        fp += len(actual - expected)
        fn += len(expected - actual)
        if expected != actual:
            misses.append(f"{case['name']}: +{actual - expected} -{expected - actual}")
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    assert precision >= MIN_PRECISION and recall >= MIN_RECALL, (
        f"precision={precision:.3f} recall={recall:.3f}\n" + "\n".join(misses)
    )


@pytest.mark.parametrize("case", [c for c in CORPUS if c.get("skipped")], ids=lambda c: c["name"])
def test_corpus_skipped(case: dict[str, Any]) -> None:
    actual = {f"{s.type.value} {s.value} {s.reason.value}" for s in extract(case["text"]).skipped}
    assert set(case["skipped"]) <= actual
