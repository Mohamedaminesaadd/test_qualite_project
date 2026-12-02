"""Deterministic task guardrails for the endpoint-review crew.

Pydantic validation (via ``output_pydantic``) guarantees *shape*. These
guardrails check *meaning* against facts code already knows, so the model
cannot drift to a different endpoint, invent path parameters or produce an
internally inconsistent rating. On failure CrewAI feeds the message back to the
agent and retries (bounded by ``guardrail_max_retries``).

Signature required by CrewAI: ``(TaskOutput) -> tuple[bool, Any]``.

No ``from __future__ import annotations`` in this module: CrewAI validates the
guardrail's return annotation with ``inspect.signature`` (no ``eval_str``), so
the annotation must be a real ``tuple[bool, Any]`` object, not a string.
"""

from collections.abc import Callable
from typing import Any

from crewai.tasks.task_output import TaskOutput

from aisec_worker.agents.structured import accept, parse_structured
from aisec_worker.contracts.common import SEVERITY_SCORE_BANDS, severity_bands_prompt
from aisec_worker.contracts.endpoint_review import (
    EndpointAnalysis,
    EndpointSpec,
    SecurityEvaluation,
)

Guardrail = Callable[[TaskOutput], tuple[bool, Any]]

CLIENT_CONTROLLED_LOCATIONS = frozenset({"path", "query", "body"})


def _norm_path(path: str) -> str:
    return path.rstrip("/") or "/"


def check_endpoint_analysis(analysis: EndpointAnalysis, spec: EndpointSpec) -> list[str]:
    errors: list[str] = []
    if analysis.method != spec.method or _norm_path(analysis.path) != _norm_path(spec.path):
        errors.append(
            f"The analysis must describe exactly {spec.method} {spec.path}, "
            f"not {analysis.method} {analysis.path}."
        )

    declared = {p.name for p in spec.parameters}
    analysed = {p.name for p in analysis.parameters}
    missing = sorted(declared - analysed)
    if missing:
        errors.append(f"Every declared parameter must be analysed; missing: {', '.join(missing)}.")

    path_params = spec.path_parameters()
    invented = sorted(
        p.name for p in analysis.parameters if p.location == "path" and p.name not in path_params
    )
    if invented:
        errors.append(
            f"Path parameters {', '.join(invented)} do not exist in {spec.path}; "
            "only describe parameters present in the specification."
        )

    # Anything the client sends in the path, query string or body is client-controlled.
    wrongly_trusted = sorted(
        p.name
        for p in analysis.parameters
        if p.location in CLIENT_CONTROLLED_LOCATIONS and not p.user_controlled
    )
    if wrongly_trusted:
        errors.append(
            f"Parameters {', '.join(wrongly_trusted)} are sent by the client in the request "
            "path, query string or body, so user_controlled must be true for them."
        )

    requires_auth = spec.authentication.scheme != "none"
    if analysis.authentication_required != requires_auth:
        errors.append(
            f"authentication_required must be {str(requires_auth).lower()}: the specification "
            f"declares authentication scheme '{spec.authentication.scheme}'."
        )
    return errors


def check_security_evaluation(evaluation: SecurityEvaluation, spec: EndpointSpec) -> list[str]:
    errors: list[str] = []
    if evaluation.method != spec.method or _norm_path(evaluation.path) != _norm_path(spec.path):
        errors.append(
            f"The evaluation must be about exactly {spec.method} {spec.path}, "
            f"not {evaluation.method} {evaluation.path}."
        )

    low, high = SEVERITY_SCORE_BANDS[evaluation.overall_risk]
    if not low <= evaluation.risk_score <= high:
        errors.append(
            f"risk_score {evaluation.risk_score} is inconsistent with overall_risk "
            f"'{evaluation.overall_risk}'. Use these bands: {severity_bands_prompt()}."
        )

    if evaluation.overall_risk != "low" and not evaluation.risks:
        errors.append(
            f"overall_risk is '{evaluation.overall_risk}' but no risks are listed; "
            "list the risks that justify the rating."
        )

    titles = [r.title.casefold() for r in evaluation.risks]
    if len(titles) != len(set(titles)):
        errors.append("Each risk must be listed once; remove duplicate risk titles.")
    return errors


def endpoint_analysis_guardrail(spec: EndpointSpec) -> Guardrail:
    def guardrail(result: TaskOutput) -> tuple[bool, Any]:
        analysis, problem = parse_structured(result, EndpointAnalysis)
        if analysis is None:
            return False, problem
        errors = check_endpoint_analysis(analysis, spec)
        return (False, " ".join(errors)) if errors else accept(result, analysis)

    guardrail.__name__ = "endpoint_analysis_guardrail"
    return guardrail


def security_evaluation_guardrail(spec: EndpointSpec) -> Guardrail:
    def guardrail(result: TaskOutput) -> tuple[bool, Any]:
        evaluation, problem = parse_structured(result, SecurityEvaluation)
        if evaluation is None:
            return False, problem
        errors = check_security_evaluation(evaluation, spec)
        return (False, " ".join(errors)) if errors else accept(result, evaluation)

    guardrail.__name__ = "security_evaluation_guardrail"
    return guardrail
