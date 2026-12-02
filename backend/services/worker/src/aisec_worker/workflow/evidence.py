"""Execution evidence: where it comes from and how signals are attached.

``EvidenceProvider`` is the read side of the isolated testing service: after
the execution service has run the approved tests, it returns one baseline per
endpoint plus one evidence item per executed test (redacted and truncated).
In production that is the execution gateway. ``SimulatedEvidenceProvider``
answers from a behaviour table instead, so the whole workflow can be
demonstrated and tested without sending a single request to any system.

``attach_signals`` is the deterministic detection step: it runs the evidence
detectors on each test response against its endpoint's baseline. It keeps the
signals of the detectors the test declared, plus any *strong* signal
(credential leak, stack trace, auth bypass), and the strongest per detector.
Weak off-target observations, such as a missing header on every response, are
dropped so they do not inflate unrelated findings.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from aisec_worker.contracts.findings import ExecutionEvidence, Signal
from aisec_worker.contracts.recon import InventoryEndpoint
from aisec_worker.contracts.test_plan import TestCaseSpec
from aisec_worker.detectors.indicators import analyze_evidence
from aisec_worker.detectors.redaction import redact

_STRENGTH = {"weak": 1, "medium": 2, "strong": 3}


class EvidenceProvider(ABC):
    @abstractmethod
    def collect(
        self,
        scan_id: str,
        executed: Sequence[TestCaseSpec],
        inventory: Sequence[InventoryEndpoint],
    ) -> list[ExecutionEvidence]:
        """Baselines for the touched endpoints first, then one item per executed test."""


@dataclass(frozen=True)
class SimulatedResponse:
    status: int
    body: Any
    headers: Mapping[str, str] = field(default_factory=dict)
    signals: tuple[Signal, ...] = ()  # context-dependent detectors the gateway would compute


Behaviour = Callable[[InventoryEndpoint, TestCaseSpec | None], SimulatedResponse]


class SimulatedEvidenceProvider(EvidenceProvider):
    """Deterministic, network-free stand-in for the testing service's evidence."""

    SIMULATED_HEADER = {"x-aisec-simulated": "true", "content-type": "application/json"}

    def __init__(self, behaviour: Behaviour) -> None:
        self._behaviour = behaviour
        self.collected: list[str] = []  # scan ids, for tests

    def collect(
        self,
        scan_id: str,
        executed: Sequence[TestCaseSpec],
        inventory: Sequence[InventoryEndpoint],
    ) -> list[ExecutionEvidence]:
        self.collected.append(scan_id)
        endpoints = {e.ref: e for e in inventory}
        touched = sorted({t.endpoint_ref for t in executed}, key=lambda r: int(r[1:]))
        items: list[ExecutionEvidence] = []

        def add(endpoint: InventoryEndpoint, test: TestCaseSpec | None) -> None:
            response = self._behaviour(endpoint, test)
            body = response.body if isinstance(response.body, str) else json.dumps(response.body)
            excerpt, _ = redact(body[:4000])
            items.append(
                ExecutionEvidence(
                    ref=f"X{len(items) + 1:02d}",
                    test_ref=test.ref if test else None,
                    endpoint_ref=endpoint.ref,
                    kind="test" if test else "baseline",
                    status_code=response.status,
                    latency_ms=40 + 7 * len(items),
                    response_excerpt=excerpt,
                    response_headers={**self.SIMULATED_HEADER, **dict(response.headers)},
                    signals=list(response.signals),
                )
            )

        for ref in touched:
            add(endpoints[ref], None)
        for test in executed:
            add(endpoints[test.endpoint_ref], test)
        return items


def attach_signals(
    evidence: Sequence[ExecutionEvidence], tests: Sequence[TestCaseSpec]
) -> list[ExecutionEvidence]:
    """Deterministic detection: add detector signals from each response vs its baseline."""
    endpoint_of = {t.ref: t.endpoint_ref for t in tests}
    declared = {t.ref: set(t.detectors) for t in tests}
    baselines = {e.endpoint_ref: e for e in evidence if e.kind == "baseline" and e.endpoint_ref}
    enriched: list[ExecutionEvidence] = []
    for item in evidence:
        endpoint_ref = item.endpoint_ref or endpoint_of.get(item.test_ref or "")
        if item.kind != "test" or endpoint_ref is None:
            enriched.append(item)
            continue
        best: dict[str, Signal] = {s.detector: s for s in item.signals}
        for indicator in analyze_evidence(item, baselines.get(endpoint_ref)):
            if indicator.related_detector is None:
                continue
            on_target = indicator.related_detector in declared.get(item.test_ref or "", set())
            if not on_target and indicator.strength != "strong":
                continue
            candidate = Signal(
                detector=indicator.related_detector,
                strength=indicator.strength,
                detail=indicator.detail[:300],
            )
            current = best.get(candidate.detector)
            if current is None or _STRENGTH[candidate.strength] > _STRENGTH[current.strength]:
                best[candidate.detector] = candidate
        enriched.append(item.model_copy(update={"signals": list(best.values())[:10]}))
    return enriched
