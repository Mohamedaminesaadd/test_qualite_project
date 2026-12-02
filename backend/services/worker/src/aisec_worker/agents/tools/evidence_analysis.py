"""EvidenceAnalysisTool: security indicators in a sanitised HTTP response of this run.

The agent names an evidence item (``X02``) and optionally its baseline
(``X01``). The tool applies deterministic detectors (database errors, stack
traces, credential material, sensitive fields, personal data, internal
addresses, marker reflection, header and CORS issues, version disclosure, and
status/size differences against the baseline) and returns structured
observations. Snippets are redacted again before they are returned, so
credentials never reach the model even if upstream redaction missed one.
"""

from __future__ import annotations

from typing import ClassVar

from pydantic import BaseModel, ConfigDict, Field, model_validator

from aisec_worker.agents.tools.common import ContextTool, ToolArgs
from aisec_worker.agents.tools.context import ToolFailure
from aisec_worker.detectors.indicators import Indicator, analyze_evidence
from aisec_worker.detectors.redaction import redact


class EvidenceAnalysisInput(ToolArgs):
    evidence_ref: str = Field(pattern=r"^X\d{2,4}$")
    baseline_ref: str | None = Field(default=None, pattern=r"^X\d{2,4}$")

    @model_validator(mode="after")
    def _different(self) -> EvidenceAnalysisInput:
        if self.baseline_ref == self.evidence_ref:
            raise ValueError("baseline_ref must differ from evidence_ref")
        return self


class EvidenceObservations(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_ref: str
    test_ref: str | None
    kind: str
    status_code: int | None
    baseline_ref: str | None
    baseline_status_code: int | None
    indicators: list[Indicator]
    strongest: str = Field(description="none | weak | medium | strong")
    unredacted_secrets_found: int = Field(
        description="Secrets the upstream redaction missed (values withheld)."
    )


_ORDER = {"none": 0, "weak": 1, "medium": 2, "strong": 3}


class EvidenceAnalysisTool(ContextTool):
    name: str = "evidence_analysis"
    description: str = (
        "Analyse one sanitised HTTP response of this run by its evidence ref (e.g. X02), "
        "optionally against a baseline ref (e.g. X01). Returns security indicators (errors, "
        "data exposure, reflection, headers, status/size differences) with strengths."
    )
    args_schema: type[BaseModel] = EvidenceAnalysisInput
    output_model: ClassVar[type[BaseModel]] = EvidenceObservations

    def execute(self, args: EvidenceAnalysisInput) -> EvidenceObservations:
        ctx = self.context
        item = ctx.evidence_item(args.evidence_ref)
        baseline = ctx.evidence_item(args.baseline_ref) if args.baseline_ref else None
        if baseline is not None and baseline.kind != "baseline":
            raise ToolFailure("invalid_input", f"{args.baseline_ref} is not a baseline response")
        _, missed = redact(item.response_excerpt)
        indicators = analyze_evidence(item, baseline)
        strongest = max((i.strength for i in indicators), key=lambda s: _ORDER[s], default="none")
        return EvidenceObservations(
            evidence_ref=item.ref,
            test_ref=item.test_ref,
            kind=item.kind,
            status_code=item.status_code,
            baseline_ref=baseline.ref if baseline else None,
            baseline_status_code=baseline.status_code if baseline else None,
            indicators=indicators,
            strongest=strongest,
            unredacted_secrets_found=missed,
        )
