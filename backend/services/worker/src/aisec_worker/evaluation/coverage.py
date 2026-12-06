"""What each system actually tested: the basis for true negatives and for explaining misses.

A unit is (category, method, endpoint template[, parameter]). True negatives are counted
only for negative controls a system tested; a missed vulnerability is still a false
negative, annotated as *tested* or *not tested* so the report can tell detection failures
from coverage gaps.

* AI: the test cases that were actually executed (from the scan export); tests planned
  but not executed, or whose execution failed, are recorded as incomplete.
* ZAP passive: every endpoint ZAP observed (a request reached the target) crossed with the
  categories its passive rules can detect (``ZAP_CAPABILITIES``). This capability profile
  is an explicit, documented assumption, stored with every run.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from aisec_worker.evaluation.normalize import endpoint_resolver

# Categories a ZAP scan mode can detect at all (assumption recorded in every result).
ZAP_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "passive": ("API3:2023", "API8:2023"),  # headers, CORS, disclosure, error/hash disclosure
    "active": ("API3:2023", "API8:2023", "API7:2023"),  # + injection, traversal, SSRF probes
}


class TestedUnit(BaseModel):
    __test__ = False
    model_config = ConfigDict(extra="forbid", frozen=True)

    category: str
    method: str
    endpoint: str
    parameter: str | None = None


class Coverage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    units: list[TestedUnit] = Field(default_factory=list)
    planned: int = 0
    executed: int = 0
    failed: list[str] = Field(default_factory=list, description="Executed but failed/blocked.")
    not_executed: list[str] = Field(default_factory=list, description="Planned, never executed.")
    assumption: str = ""

    def tests(
        self,
        category_options: Iterable[str],
        method: str,
        endpoint: str,
        parameter: str | None = None,
    ) -> bool:
        categories = set(category_options)
        for unit in self.units:
            if unit.category not in categories:
                continue
            if endpoint != "*" and (
                unit.endpoint != endpoint or (method != "*" and unit.method != method)
            ):
                continue
            if parameter and unit.parameter and unit.parameter.lower() != parameter.lower():
                continue
            return True
        return False


def ai_coverage(export: Mapping[str, Any]) -> Coverage:
    endpoints = {e["ref"]: e for e in export.get("endpoints", [])}
    results = {r["test_ref"]: r for r in export.get("test_results", [])}
    units, failed, not_executed = set(), [], []
    scenarios = export.get("scenarios", [])
    for s in scenarios:
        if not s.get("executable"):
            continue
        result = results.get(s["ref"])
        if result is None:
            not_executed.append(s["ref"])
            continue
        if result.get("status_code") is None:
            failed.append(s["ref"])
            continue
        ep = endpoints.get(s["endpoint_ref"])
        if ep is None:
            continue
        params = [m["name"] for m in s.get("mutations", []) if m.get("location") != "header"] or [
            None
        ]
        for param in params:
            units.add(
                TestedUnit(
                    category=s["category"],
                    method=ep["method"],
                    endpoint=ep["path"],
                    parameter=param,
                )
            )
    return Coverage(
        units=sorted(units, key=lambda u: (u.category, u.endpoint, u.method, u.parameter or "")),
        planned=sum(1 for s in scenarios if s.get("executable")),
        executed=len(results),
        failed=failed,
        not_executed=not_executed,
        assumption="AI coverage = executed test cases (category, endpoint, mutated parameters).",
    )


def zap_coverage(
    run: Mapping[str, Any], *, operations: Iterable[tuple[str, str]], mode: str
) -> Coverage:
    resolve = endpoint_resolver(operations)
    categories = ZAP_CAPABILITIES[mode]
    units = set()
    observed = [o for o in run.get("observations", []) if o.get("outcome") == "sent"]
    for o in observed:
        path = str(o["item"]).split("?", 1)[0]
        endpoint = resolve("GET", path)
        for category in categories:
            units.add(TestedUnit(category=category, method="GET", endpoint=endpoint))
    failed = [
        o["item"] for o in run.get("observations", []) if o.get("outcome") in ("failed", "refused")
    ]
    return Coverage(
        units=sorted(units, key=lambda u: (u.category, u.endpoint)),
        planned=len(run.get("observations", [])),
        executed=len(observed),
        failed=failed,
        assumption=f"ZAP {mode} coverage = observed endpoints x categories {list(categories)}.",
    )
