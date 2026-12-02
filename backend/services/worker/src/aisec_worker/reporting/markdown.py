"""Deterministic Markdown report renderer.

Facts come only from ``ReportInput`` (built by code from verified findings);
prose comes from the Report Generator's ``ReportNarrative``. Every string from
the model or from target data is HTML-escaped and flattened to a single
paragraph, so the report cannot carry active content into a later HTML/PDF
rendering step.
"""

from __future__ import annotations

import html

from aisec_worker.agents.untrusted import sanitize_text
from aisec_worker.contracts.report import ReportInput, ReportNarrative

_SEVERITY_ORDER = ("critical", "high", "medium", "low")


def _t(value: object, max_len: int = 4000) -> str:
    return html.escape(sanitize_text(value, max_len), quote=False)


def _code(value: object) -> str:
    return "`" + sanitize_text(value, 300).replace("`", "'") + "`"


def render_markdown(data: ReportInput, narrative: ReportNarrative) -> str:
    m = data.metrics
    lines: list[str] = [
        f"# {_t(data.report_title, 200)}",
        "",
        f"- **Target:** {_t(data.target_name, 200)}",
        f"- **Scan:** {_code(data.scan_id)}",
        f"- **Generated:** {data.generated_at.isoformat(timespec='seconds')}",
        "",
        "## Executive summary",
        "",
        _t(narrative.executive_summary),
        "",
        "## Results at a glance",
        "",
        "| Classification | Count |",
        "|---|---|",
        *[f"| {_t(k)} | {v} |" for k, v in sorted(m.by_classification.items())],
        "",
        "| Severity (reported findings) | Count |",
        "|---|---|",
        *[f"| {sev} | {m.by_severity.get(sev, 0)} |" for sev in _SEVERITY_ORDER],
        "",
        f"Reported findings (confirmed + potential): **{m.reported_findings}** of "
        f"{m.total_findings} analysed.",
        "",
        "## Scope and methodology",
        "",
        _t(narrative.scope_and_methodology),
        "",
        "## Findings",
        "",
    ]
    narratives = {n.finding_ref: n for n in narrative.finding_narratives}
    ordered = sorted(
        data.findings,
        key=lambda f: (
            _SEVERITY_ORDER.index(f.severity) if f.severity in _SEVERITY_ORDER else 9,
            f.ref,
        ),
    )
    if not ordered:
        lines += ["No confirmed or potential findings.", ""]
    for f in ordered:
        n = narratives.get(f.ref)
        score = f" (CVSS {f.cvss_score})" if f.cvss_score is not None else ""
        lines += [
            f"### {_t(f.ref, 12)}: {_t(f.title, 200)}",
            "",
            f"- **Severity:** {_t(f.severity)}{score}",
            f"- **Classification:** {_t(f.classification)}",
            f"- **Category:** {_t(f.category)}",
            f"- **Endpoint:** {_code(f'{f.method} {f.path}')}",
            "",
            _t(n.narrative) if n else _t(f.reasoning),
            "",
        ]
        if n:
            lines += [f"**Business impact.** {_t(n.business_impact)}", "", "**Remediation:**", ""]
            lines += [f"{i}. {_t(step)}" for i, step in enumerate(n.remediation_steps, 1)]
            lines.append("")
    if narrative.remediation_roadmap:
        lines += ["## Remediation roadmap", "", "| Horizon | Action | Findings |", "|---|---|---|"]
        for item in narrative.remediation_roadmap:
            refs = ", ".join(_t(r, 12) for r in item.finding_refs)
            lines.append(f"| {item.horizon.replace('_', ' ')} | {_t(item.action, 600)} | {refs} |")
        lines.append("")
    lines += ["## Conclusion", "", _t(narrative.conclusion), ""]
    return "\n".join(lines)
