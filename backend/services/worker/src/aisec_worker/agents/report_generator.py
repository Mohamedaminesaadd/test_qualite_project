"""Agent 7: Report Generator Agent (Security Reporting Specialist).

Input   ``ReportInput``: verified confirmed/potential findings plus metrics
        computed by code over all findings.
Output  ``ReportNarrative``: executive summary, methodology, per-finding
        narratives, remediation roadmap, conclusion.
Tools   none.

Guardrail: exactly one narrative per reported finding; roadmap refs exist; any
count the model states ("3 critical", "5 findings") must equal the metrics;
no HTML and no links. ``generate_report`` renders the final Markdown
deterministically.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from aisec_worker.agents.base import AgentDefinition, AgentRunner, PromptParts
from aisec_worker.agents.untrusted import sanitize_text, to_prompt_json
from aisec_worker.contracts.findings import VerifiedFinding
from aisec_worker.contracts.report import (
    ReportFinding,
    ReportInput,
    ReportMetrics,
    ReportNarrative,
    SecurityReport,
)
from aisec_worker.reporting import render_markdown

_REPORTED = ("confirmed", "potential")
_NUMBER_WORDS = {
    "no": 0, "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
    "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
}  # fmt: skip
_COUNT_CLAIM = re.compile(
    r"\b(\d+|" + "|".join(_NUMBER_WORDS) + r")\s+(?:(critical|high|medium|low)[\s-]+)?"
    r"(?:severity\s+|risk\s+)?(findings?|vulnerabilit(?:y|ies)|issues?|weakness(?:es)?)\b",
    re.IGNORECASE,
)
_HTML = re.compile(r"<\s*/?\s*[a-zA-Z][^>]*>")
_LINK = re.compile(r"(?i)\b(?:https?|ftp|javascript|data):|www\.")
_MAX_ERRORS = 8


def render(data: ReportInput) -> PromptParts:
    return (
        {
            "metrics_json": data.metrics.model_dump_json(),
            "scan_id": sanitize_text(data.scan_id, 64),
        },
        {
            "report_title": sanitize_text(data.report_title, 200),
            "target_name": sanitize_text(data.target_name, 200),
            "findings_json": to_prompt_json(data.findings, max_chars=14_000, what="Findings"),
        },
    )


def _allowed_counts(m: ReportMetrics) -> tuple[set[int], dict[str, int]]:
    totals = {
        m.total_findings,
        m.reported_findings,
        *m.by_classification.values(),
        *m.by_category.values(),
    }
    return totals | set(m.by_severity.values()), dict(m.by_severity)


def _texts(n: ReportNarrative) -> list[tuple[str, str]]:
    items = [
        ("executive_summary", n.executive_summary),
        ("scope_and_methodology", n.scope_and_methodology),
        ("conclusion", n.conclusion),
    ]
    for f in n.finding_narratives:
        items += [
            (f"{f.finding_ref}.narrative", f.narrative),
            (f"{f.finding_ref}.business_impact", f.business_impact),
        ]
        items += [(f"{f.finding_ref}.remediation", s) for s in f.remediation_steps]
    items += [("roadmap", r.action) for r in n.remediation_roadmap]
    return items


def check(data: ReportInput, out: ReportNarrative, _extras: Mapping[str, Any]) -> list[str]:
    refs = {f.ref for f in data.findings}
    errors: list[str] = []
    counts = Counter(n.finding_ref for n in out.finding_narratives)
    if missing := sorted(refs - set(counts)):
        errors.append(f"Missing finding narratives for {missing}.")
    if unknown := sorted(set(counts) - refs):
        errors.append(f"Narratives for unknown findings {unknown}; write only for {sorted(refs)}.")
    if dupes := sorted(r for r, c in counts.items() if c > 1):
        errors.append(f"Exactly one narrative per finding; duplicates for {dupes}.")
    for item in out.remediation_roadmap:
        if unknown := sorted(set(item.finding_refs) - refs):
            errors.append(f"Roadmap item references unknown findings {unknown}.")

    allowed, by_severity = _allowed_counts(data.metrics)
    for where, text in _texts(out):
        if _HTML.search(text) or _LINK.search(text):
            errors.append(f"{where}: plain text only (no HTML, scripts or links).")
        for number, severity, _noun in _COUNT_CLAIM.findall(text):
            value = _NUMBER_WORDS.get(number.lower()) if not number.isdigit() else int(number)
            if value is None:
                continue
            if severity and value != by_severity.get(severity.lower(), 0):
                errors.append(
                    f"{where}: says {value} {severity} but the metrics show "
                    f"{by_severity.get(severity.lower(), 0)}; use the metrics or omit the count."
                )
            elif not severity and value not in allowed:
                errors.append(
                    f"{where}: the count {value} does not appear in the metrics; omit it."
                )
    return errors[:_MAX_ERRORS]


REPORT_GENERATOR: AgentDefinition[ReportInput, ReportNarrative] = AgentDefinition(
    key="report_generator",
    title="Report Generator Agent",
    input_model=ReportInput,
    output_model=ReportNarrative,
    temperature=0.4,
    render=render,
    check=check,
    error_handling=(
        "Only verified findings are accepted (build_report_input); invalid input -> "
        "AgentInputError.",
        "Missing/unknown/duplicate narratives, count claims that contradict the metrics, HTML "
        "or links -> guardrail feedback and bounded retry -> GuardrailRejectedError.",
        "The final Markdown is rendered by code with every model/target string escaped.",
    ),
)


def build_report_input(
    findings: list[VerifiedFinding],
    *,
    report_title: str,
    target_name: str,
    scan_id: str,
    generated_at: datetime | None = None,
) -> ReportInput:
    """Facts for the report, computed by code from verified findings."""
    reported = [v for v in findings if v.finding.classification in _REPORTED]
    metrics = ReportMetrics(
        total_findings=len(findings),
        reported_findings=len(reported),
        by_classification=dict(Counter(v.finding.classification for v in findings)),
        by_severity=dict(Counter(v.finding.severity for v in reported)),
        by_category=dict(Counter(v.finding.category.code for v in reported)),
    )
    return ReportInput(
        report_title=report_title,
        target_name=target_name,
        scan_id=scan_id,
        generated_at=generated_at or datetime.now(UTC),
        findings=[
            ReportFinding(
                ref=v.finding.ref,
                title=v.finding.title,
                category=v.finding.category.value,
                classification=v.finding.classification,
                severity=v.finding.severity,
                cvss_score=v.cvss_score,
                method=v.method,
                path=v.path,
                reasoning=v.finding.reasoning,
                remediation=v.finding.remediation,
            )
            for v in reported
        ],
        metrics=metrics,
    )


def generate_report(
    runner: AgentRunner, data: ReportInput, *, preflight: bool = True
) -> SecurityReport:
    value = runner.validate_input(REPORT_GENERATOR, data)
    narrative = runner.run(REPORT_GENERATOR, value, preflight=preflight).output
    return SecurityReport(
        input=value, narrative=narrative, markdown=render_markdown(value, narrative)
    )
