"""Agent 6: Result Analyzer Agent (Security Findings Analyst).

Input   ``ResultAnalysisInput``: one endpoint, its executed tests, execution
        evidence with deterministic detector signals.
Output  ``FindingsReport``: findings classified confirmed / potential /
        false_positive / inconclusive.
Tools   none.

Guardrail (the model may only claim what the evidence supports):
* every test is covered by a finding; refs are unique; nothing is invented;
* cited evidence belongs to the finding's tests (or is a baseline);
* "confirmed" requires at least one cited medium/strong detector signal;
* a CVSS vector, if given, must parse, and its code-computed score band must
  match the stated severity.
``verify_findings`` then attaches the code-computed CVSS score and the
strongest signal.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from typing import Any

from aisec_worker.agents.base import AgentDefinition, AgentRunner, PromptParts, toolkit_for
from aisec_worker.agents.tools.context import ToolContext
from aisec_worker.agents.untrusted import sanitize_text, to_prompt_json
from aisec_worker.contracts.common import OwaspApiCategory, severity_bands_prompt
from aisec_worker.contracts.findings import (
    ExecutionEvidence,
    FindingsReport,
    ResultAnalysisInput,
    VerifiedFinding,
)
from aisec_worker.scoring import CvssError, base_score

_STRENGTH = {"none": 0, "weak": 1, "medium": 2, "strong": 3}
_MAX_ERRORS = 8


def _prompt_evidence(evidence: list[ExecutionEvidence]) -> list[ExecutionEvidence]:
    # Target content is hostile: strip control/bidi characters and bound every excerpt.
    return [
        e.model_copy(update={"response_excerpt": sanitize_text(e.response_excerpt, 1200)})
        for e in evidence
    ]


def render(data: ResultAnalysisInput) -> PromptParts:
    categories = "\n".join(f"- {c.value}" for c in OwaspApiCategory)
    return (
        {"owasp_categories": categories, "severity_bands": severity_bands_prompt()},
        {
            "endpoint_json": data.endpoint.model_dump_json(),
            "tests_json": to_prompt_json(data.test_cases, max_chars=6_000, what="Tests"),
            "evidence_json": to_prompt_json(
                _prompt_evidence(data.evidence), max_chars=12_000, what="Evidence"
            ),
        },
    )


def _strongest(evidence: list[ExecutionEvidence]) -> str:
    best = "none"
    for e in evidence:
        for s in e.signals:
            if _STRENGTH[s.strength] > _STRENGTH[best]:
                best = s.strength
    return best


def check(data: ResultAnalysisInput, out: FindingsReport, _extras: Mapping[str, Any]) -> list[str]:
    tests = {t.ref for t in data.test_cases}
    evidence = {e.ref: e for e in data.evidence}
    errors: list[str] = []

    if dupes := sorted(r for r, n in Counter(f.ref for f in out.findings).items() if n > 1):
        errors.append(f"Finding refs must be unique: {dupes}.")
    covered: set[str] = set()
    for f in out.findings:
        if f.endpoint_ref != data.endpoint.ref:
            errors.append(f"{f.ref}: endpoint_ref must be {data.endpoint.ref}.")
        if unknown := sorted(set(f.test_refs) - tests):
            errors.append(f"{f.ref}: unknown test refs {unknown}.")
        covered.update(f.test_refs)
        cited = []
        for ref in f.evidence_refs:
            item = evidence.get(ref)
            if item is None:
                errors.append(f"{f.ref}: evidence {ref} does not exist.")
            elif item.kind == "test" and item.test_ref not in f.test_refs:
                errors.append(
                    f"{f.ref}: evidence {ref} belongs to {item.test_ref}, not to this finding."
                )
            else:
                cited.append(item)
        if f.classification == "confirmed" and _STRENGTH[_strongest(cited)] < _STRENGTH["medium"]:
            errors.append(
                f"{f.ref}: 'confirmed' needs a medium or strong detector signal in the cited "
                "evidence; use 'potential' or 'inconclusive' otherwise."
            )
        if f.cvss_vector:
            try:
                score = base_score(f.cvss_vector)
            except CvssError as exc:
                errors.append(f"{f.ref}: invalid cvss_vector ({exc}); fix it or use null.")
            else:
                band = "low" if score.severity == "none" else score.severity
                if band != f.severity:
                    errors.append(
                        f"{f.ref}: the vector scores {score.score} ({band}) but severity is "
                        f"'{f.severity}'; make them consistent."
                    )
    if missing := sorted(tests - covered):
        errors.append(f"Tests {missing} are not covered by any finding.")
    return errors[:_MAX_ERRORS]


RESULT_ANALYZER: AgentDefinition[ResultAnalysisInput, FindingsReport] = AgentDefinition(
    key="result_analyzer",
    title="Result Analyzer Agent",
    input_model=ResultAnalysisInput,
    output_model=FindingsReport,
    temperature=0.1,
    render=render,
    check=check,
    error_handling=(
        "Invalid or oversized evidence -> AgentInputError (evidence excerpts are sanitised and "
        "bounded before prompting).",
        "Uncovered tests, foreign/unknown evidence, 'confirmed' without a medium/strong signal, "
        "invalid CVSS vector or severity/score mismatch -> guardrail feedback and bounded "
        "retry -> GuardrailRejectedError.",
        "CVSS scores are always computed by code (verify_findings).",
    ),
)


def verify_findings(data: ResultAnalysisInput, report: FindingsReport) -> list[VerifiedFinding]:
    evidence = {e.ref: e for e in data.evidence}
    verified = []
    for f in report.findings:
        cited = [evidence[r] for r in f.evidence_refs if r in evidence]
        score = base_score(f.cvss_vector).score if f.cvss_vector else None
        verified.append(
            VerifiedFinding(
                finding=f,
                method=data.endpoint.method,
                path=data.endpoint.path,
                cvss_score=score,
                strongest_signal=_strongest(cited),  # type: ignore[arg-type]
            )
        )
    return verified


def analyze_results(
    runner: AgentRunner,
    data: ResultAnalysisInput,
    *,
    preflight: bool = True,
    tool_context: ToolContext | None = None,
) -> list[VerifiedFinding]:
    value = runner.validate_input(RESULT_ANALYZER, data)
    tools = toolkit_for(RESULT_ANALYZER.key, tool_context)
    report = runner.run(RESULT_ANALYZER, value, tools=tools, preflight=preflight).output
    return verify_findings(value, report)
