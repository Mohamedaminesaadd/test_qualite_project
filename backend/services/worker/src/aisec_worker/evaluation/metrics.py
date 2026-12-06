"""Precision, recall, F1 (and specificity) per run, and aggregation over repetitions.

Undefined ratios (e.g. precision with no positive detections) are ``None``, never 0 or 1:
an absent measurement is reported as absent.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Any

from aisec_worker.evaluation.matching import Confusion


def ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def scores(c: Confusion) -> dict[str, float | None]:
    precision = ratio(c.tp, c.tp + c.fp)
    recall = ratio(c.tp, c.tp + c.fn)
    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "specificity": ratio(c.tn, c.tn + c.fp),
        "recall_on_tested": ratio(c.tp, c.tp + c.fn - c.fn_untested),
    }


def describe(values: Sequence[float | None]) -> dict[str, Any]:
    present = [v for v in values if v is not None]
    if not present:
        return {"n": 0, "mean": None, "std": None, "min": None, "max": None}
    mean = sum(present) / len(present)
    std = (
        math.sqrt(sum((v - mean) ** 2 for v in present) / (len(present) - 1))
        if len(present) > 1
        else 0.0
    )
    return {"n": len(present), "mean": mean, "std": std, "min": min(present), "max": max(present)}


def aggregate(runs: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """``runs``: per-repetition dicts with ``confusion`` (Confusion fields) and ``duration_s``."""
    out: dict[str, Any] = {"repetitions": len(runs)}
    for field in Confusion.model_fields:
        out[field] = describe([float(r["confusion"][field]) for r in runs])
    for metric in ("precision", "recall", "f1", "specificity", "recall_on_tested"):
        out[metric] = describe([r["scores"][metric] for r in runs])
    out["duration_s"] = describe([r.get("duration_s") for r in runs])
    summed = Confusion(**{f: sum(r["confusion"][f] for r in runs) for f in Confusion.model_fields})
    out["pooled_confusion"] = summed.model_dump()
    out["pooled_scores"] = scores(summed)
    return out
