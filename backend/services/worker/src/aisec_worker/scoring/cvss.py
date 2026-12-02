"""CVSS v3.1 base score calculator (FIRST specification, section 7.1).

The Result Analyzer may *propose* a vector; the score is always computed here,
so a model cannot claim a 9.8 for a vector that is worth 5.3.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

_VECTOR = re.compile(r"^CVSS:3\.[01]/(.+)$")
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_VALUES = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 0.0, "C": 0.0},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


class CvssError(ValueError):
    pass


@dataclass(frozen=True)
class CvssResult:
    vector: str
    score: float
    severity: str  # none | low | medium | high | critical


def roundup(value: float) -> float:
    """CVSS v3.1 Roundup (avoids floating-point artefacts of naive ceil)."""
    as_int = round(value * 100_000)
    if as_int % 10_000 == 0:
        return as_int / 100_000.0
    return (math.floor(as_int / 10_000) + 1) / 10.0


def severity_for(score: float) -> str:
    if score == 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def parse_vector(vector: str) -> dict[str, str]:
    match = _VECTOR.match(vector.strip())
    if not match:
        raise CvssError("vector must start with CVSS:3.1/ (or CVSS:3.0/)")
    metrics: dict[str, str] = {}
    for part in match.group(1).split("/"):
        key, sep, value = part.partition(":")
        if not sep or key in metrics:
            raise CvssError(f"malformed or repeated metric {part!r}")
        metrics[key] = value
    missing = [k for k in _REQUIRED if k not in metrics]
    if missing:
        raise CvssError(f"missing base metrics: {', '.join(missing)}")
    for key in _REQUIRED:
        allowed = _PR["U"] if key == "PR" else _VALUES[key]
        if metrics[key] not in allowed:
            raise CvssError(f"invalid value {metrics[key]!r} for {key}")
    return metrics


def base_score(vector: str) -> CvssResult:
    m = parse_vector(vector)
    scope_changed = m["S"] == "C"
    iss = 1 - (1 - _VALUES["C"][m["C"]]) * (1 - _VALUES["I"][m["I"]]) * (1 - _VALUES["A"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    exploitability = (
        8.22
        * _VALUES["AV"][m["AV"]]
        * _VALUES["AC"][m["AC"]]
        * _PR["C" if scope_changed else "U"][m["PR"]]
        * _VALUES["UI"][m["UI"]]
    )
    if impact <= 0:
        score = 0.0
    elif scope_changed:
        score = roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        score = roundup(min(impact + exploitability, 10.0))
    return CvssResult(vector=vector.strip(), score=score, severity=severity_for(score))
