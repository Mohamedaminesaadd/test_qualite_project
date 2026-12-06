"""Matching detections against the ground truth and building the confusion matrix.

Rules (deterministic; documented in docs/EVALUATION.md):

* A detection matches a ground-truth vulnerability when its category is one of the entry's
  categories, its endpoint matches (same method and path template, or the entry is
  target-wide ``*``) and, where the entry lists the tool's own references (ZAP plugin/CWE
  for ZAP, catalogue techniques for the AI system), it shares one of them. With
  ``level="parameter"`` a stated parameter must also agree. When several entries qualify,
  the one sharing a reference (CWE, ZAP plugin, technique) and then a parameter wins.
  Each detection matches at most one entry.
* Ground-truth vulnerability: TP if at least one detection matched (further matches are
  *duplicates*, not extra TPs), otherwise FN (annotated tested / not tested).
* Negative control: FP if a detection matches it, TN if the system tested the unit and
  raised nothing, otherwise *untested* (never a TN).
* Any other detection: FP when the ground truth is complete; *unverified* when it is
  partial (reported separately, never counted as TP or FP).
* With ``require_verified`` only ground-truth units with a current verification record
  take part; detections that match an unverified unit are reported as *excluded*.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.evaluation.coverage import Coverage
from aisec_worker.evaluation.ground_truth import GroundTruth, NegativeControl, Vulnerability
from aisec_worker.evaluation.normalize import Detection, template_regex

Level = Literal["endpoint", "parameter"]


class UnitOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid")

    unit_id: str
    kind: Literal["vulnerability", "negative_control"]
    category: str
    outcome: Literal["TP", "FN", "TN", "FP", "untested", "excluded"]
    tested: bool
    detections: list[str] = Field(default_factory=list)


class DetectionOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detection: Detection
    outcome: Literal["TP", "duplicate", "FP", "unverified", "excluded"]
    unit_id: str | None = None


class Confusion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    fn_untested: int = 0
    untested_negatives: int = 0
    duplicates: int = 0
    unverified: int = 0
    excluded: int = 0


class Evaluation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confusion: Confusion
    per_category: dict[str, Confusion]
    units: list[UnitOutcome]
    detections: list[DetectionOutcome]


def _endpoint_matches(unit: Vulnerability | NegativeControl, d: Detection) -> bool:
    if unit.endpoint == "*":
        return True
    if unit.method != "*" and d.method != unit.method:
        return False
    return d.endpoint == unit.endpoint or bool(template_regex(unit.endpoint).match(d.endpoint))


def _categories(unit: Vulnerability | NegativeControl) -> tuple[str, ...]:
    return unit.categories if isinstance(unit, Vulnerability) else (unit.category,)


def _references_agree(unit: Vulnerability | NegativeControl, d: Detection) -> bool:
    """When the entry names the tool's own references, the detection must share one.

    ZAP alerts carry a plugin id and CWE, AI findings the catalogue techniques of their
    tests. An unrelated ZAP rule firing on the same endpoint therefore cannot claim an entry.
    When the entry names ZAP plugins, a plugin must match: CWE classes are broad and shared
    by unrelated rules (e.g. CWE-497 by the Server and X-Powered-By header rules), so a CWE
    is used only for entries that name no plugin.
    """
    refs = unit.references
    if d.system == "zap" and refs.zap_plugins:
        return bool(set(refs.zap_plugins) & set(d.zap_plugins))
    if d.system == "zap" and refs.cwe:
        return bool(set(refs.cwe) & set(d.cwe))
    if d.system == "ai" and refs.techniques and d.techniques:
        return bool(set(refs.techniques) & set(d.techniques))
    return True


def _matches(unit: Vulnerability | NegativeControl, d: Detection, level: Level) -> bool:
    if d.category not in _categories(unit) or not _endpoint_matches(unit, d):
        return False
    if not _references_agree(unit, d):
        return False
    if level == "parameter" and unit.parameter and d.parameter:
        return unit.parameter.lower() == d.parameter.lower()
    return True


def _score(unit: Vulnerability | NegativeControl, d: Detection) -> tuple[int, int, int, int]:
    """Best candidate first: same check (plugin/technique), then same CWE, parameter, endpoint."""
    refs = unit.references
    same_check = bool(set(refs.zap_plugins) & set(d.zap_plugins)) or bool(
        set(refs.techniques) & set(d.techniques)
    )
    same_cwe = bool(set(refs.cwe) & set(d.cwe))
    same_param = bool(
        unit.parameter and d.parameter and unit.parameter.lower() == d.parameter.lower()
    )
    specific = unit.endpoint != "*"
    return (int(same_check), int(same_cwe), int(same_param), int(specific))


def evaluate(
    gt: GroundTruth,
    detections: Sequence[Detection],
    coverage: Coverage,
    *,
    level: Level = "endpoint",
    verified: set[str] | None = None,
) -> Evaluation:
    """``verified``: ids of verified units; ``None`` = use every unit (no verification gate)."""

    def active(unit_id: str) -> bool:
        return verified is None or unit_id in verified

    by_vuln: dict[str, list[str]] = {v.id: [] for v in gt.vulnerabilities}
    by_control: dict[str, list[str]] = {n.id: [] for n in gt.negative_controls}
    outcomes: list[DetectionOutcome] = []
    for d in detections:
        candidates = [v for v in gt.vulnerabilities if _matches(v, d, level)]
        if candidates:
            best = max(candidates, key=lambda v: _score(v, d))
            if not active(best.id):
                outcomes.append(DetectionOutcome(detection=d, outcome="excluded", unit_id=best.id))
                continue
            first = not by_vuln[best.id]
            by_vuln[best.id].append("|".join(map(str, d.key)))
            outcomes.append(
                DetectionOutcome(
                    detection=d, outcome="TP" if first else "duplicate", unit_id=best.id
                )
            )
            continue
        controls = [n for n in gt.negative_controls if _matches(n, d, level)]
        if controls:
            best_nc = max(controls, key=lambda n: _score(n, d))
            if not active(best_nc.id):
                outcomes.append(
                    DetectionOutcome(detection=d, outcome="excluded", unit_id=best_nc.id)
                )
                continue
            by_control[best_nc.id].append("|".join(map(str, d.key)))
            outcomes.append(DetectionOutcome(detection=d, outcome="FP", unit_id=best_nc.id))
            continue
        outcomes.append(
            DetectionOutcome(
                detection=d, outcome="FP" if gt.completeness == "complete" else "unverified"
            )
        )

    units: list[UnitOutcome] = []
    for v in gt.vulnerabilities:
        tested = coverage.tests(v.categories, v.method, v.endpoint, v.parameter)
        if not active(v.id):
            units.append(
                UnitOutcome(
                    unit_id=v.id,
                    kind="vulnerability",
                    category=v.category,
                    outcome="excluded",
                    tested=tested,
                    detections=by_vuln[v.id],
                )
            )
            continue
        units.append(
            UnitOutcome(
                unit_id=v.id,
                kind="vulnerability",
                category=v.category,
                outcome="TP" if by_vuln[v.id] else "FN",
                tested=tested,
                detections=by_vuln[v.id],
            )
        )
    for n in gt.negative_controls:
        tested = coverage.tests((n.category,), n.method, n.endpoint, n.parameter)
        if not active(n.id):
            outcome = "excluded"
        elif by_control[n.id]:
            outcome = "FP"
        else:
            outcome = "TN" if tested else "untested"
        units.append(
            UnitOutcome(
                unit_id=n.id,
                kind="negative_control",
                category=n.category,
                outcome=outcome,
                tested=tested,
                detections=by_control[n.id],
            )
        )

    confusion, per_category = Confusion(), {}

    def bump(category: str, field: str) -> None:
        setattr(confusion, field, getattr(confusion, field) + 1)
        cat = per_category.setdefault(category, Confusion())
        setattr(cat, field, getattr(cat, field) + 1)

    for u in units:
        if u.kind == "vulnerability":
            if u.outcome == "TP":
                bump(u.category, "tp")
            elif u.outcome == "FN":
                bump(u.category, "fn")
                if not u.tested:
                    bump(u.category, "fn_untested")
        elif u.outcome == "TN":
            bump(u.category, "tn")
        elif u.outcome == "untested":
            bump(u.category, "untested_negatives")
    for o in outcomes:
        category = o.detection.category or "unmapped"
        if o.outcome == "FP":
            bump(category, "fp")
        elif o.outcome == "duplicate":
            bump(category, "duplicates")
        elif o.outcome == "unverified":
            bump(category, "unverified")
        elif o.outcome == "excluded":
            bump(category, "excluded")
    return Evaluation(
        confusion=confusion, per_category=per_category, units=units, detections=outcomes
    )
