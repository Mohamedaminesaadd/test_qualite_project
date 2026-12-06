"""PDF rendering of the report document (reportlab, pure Python).

All text is escaped before it reaches reportlab's paragraph markup: evidence excerpts are
untrusted content from lab targets. Characters outside Latin-1 are transliterated or
replaced, because the built-in PDF fonts cannot render them.
"""

from __future__ import annotations

import io
import unicodedata
from typing import Any
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.charts.legends import Legend
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

_TRANSLATE = str.maketrans(
    {
        0x2026: "...", 0x2013: "-", 0x2014: "-", 0x2018: "'", 0x2019: "'", 0x201C: '"',
        0x201D: '"', 0x2022: "*", 0x2192: "->", 0x2264: "<=", 0x2265: ">=", 0x00D7: "x",
        0x00A0: " ",
    }
)  # fmt: skip
SEVERITY_COLOR = {
    "critical": "#7f1d1d",
    "high": "#b91c1c",
    "medium": "#c2410c",
    "low": "#a16207",
    "informational": "#475569",
    "info": "#475569",
}
SYSTEM_COLOR = {"ai": colors.HexColor("#4f46e5"), "zap": colors.HexColor("#0d9488")}


def _clean(value: Any, limit: int = 4000) -> str:
    text = str(value if value is not None else "-")[:limit].translate(_TRANSLATE)
    text = unicodedata.normalize("NFKD", text)
    return text.encode("latin-1", "replace").decode("latin-1")


def _p(value: Any, style: ParagraphStyle, limit: int = 4000) -> Paragraph:
    return Paragraph(escape(_clean(value, limit)), style)


def _fmt(value: Any, digits: int = 3) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


class _Styles:
    def __init__(self) -> None:
        base = getSampleStyleSheet()
        self.title = ParagraphStyle("t", parent=base["Title"], fontSize=20, spaceAfter=12)
        self.h1 = ParagraphStyle(
            "h1",
            parent=base["Heading1"],
            fontSize=15,
            spaceBefore=10,
            spaceAfter=6,
            textColor=colors.HexColor("#1e293b"),
        )
        self.h2 = ParagraphStyle(
            "h2", parent=base["Heading2"], fontSize=11.5, spaceBefore=8, spaceAfter=4
        )
        self.body = ParagraphStyle("b", parent=base["BodyText"], fontSize=9.2, leading=12)
        self.small = ParagraphStyle("s", parent=self.body, fontSize=7.8, leading=9.6)
        self.cell = ParagraphStyle("c", parent=self.body, fontSize=7.8, leading=9.4)
        self.banner = ParagraphStyle(
            "ban", parent=self.body, fontSize=9.5, leading=12, textColor=colors.white
        )
        self.mono = ParagraphStyle("m", fontName="Courier", fontSize=7, leading=8.4)


def _table(rows: list[list[Any]], widths: list[float], s: _Styles, *, header: bool = True) -> Table:
    data = [[c if not isinstance(c, str) else _p(c, s.cell, 1200) for c in row] for row in rows]
    table = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0"))]
    table.setStyle(TableStyle(style))
    return table


def _banner(text: str, color: str, s: _Styles, width: float) -> Table:
    t = Table([[_p(text, s.banner)]], colWidths=[width])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(color)),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    return t


def _scores_chart(systems: dict[str, Any]) -> Drawing | None:
    names = [n for n in ("ai", "zap") if systems.get(n, {}).get("available")]
    if not names:
        return None
    metrics = ["precision", "recall", "f1"]
    drawing = Drawing(16 * cm, 6 * cm)
    chart = VerticalBarChart()
    chart.x, chart.y, chart.width, chart.height = 1.2 * cm, 1.0 * cm, 10.5 * cm, 4.4 * cm
    chart.data = [[float(systems[n]["scores"][m] or 0.0) for m in metrics] for n in names]
    chart.categoryAxis.categoryNames = ["Precision", "Recall", "F1"]
    chart.valueAxis.valueMin, chart.valueAxis.valueMax, chart.valueAxis.valueStep = 0, 1, 0.25
    chart.barSpacing, chart.groupSpacing = 2, 10
    for i, name in enumerate(names):
        chart.bars[i].fillColor = SYSTEM_COLOR[name]
    legend = Legend()
    legend.x, legend.y, legend.alignment = 12.3 * cm, 4.6 * cm, "right"
    legend.colorNamePairs = [
        (SYSTEM_COLOR[n], "AI multi-agent" if n == "ai" else "OWASP ZAP") for n in names
    ]
    drawing.add(chart)
    drawing.add(legend)
    return drawing


def render(doc: dict[str, Any]) -> bytes:
    s = _Styles()
    buffer = io.BytesIO()
    width = A4[0] - 3.4 * cm
    pdf = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=1.7 * cm,
        rightMargin=1.7 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.6 * cm,
        title=f"Security assessment {doc['scan_id']}",
        author="AI-Assisted API Security Testing Platform",
    )
    prov, target = doc["provenance"], doc["target"]
    story: list[Any] = [
        _p("Security assessment report", s.title),
        _p(f"Scan {doc['scan_id']}  -  target {target['name']} ({target['target_id']})", s.body),
        _p(f"Generated {doc['generated_at']}  -  scan status {prov['scan_status']}", s.small),
        Spacer(1, 6),
        _banner(prov["notice"], "#b91c1c" if prov["simulated"] else "#0f766e", s, width),
        Spacer(1, 4),
    ]
    if not prov["completed"]:
        story.append(
            _banner(
                f"The scan is {prov['scan_status']}: this document reflects partial results.",
                "#a16207",
                s,
                width,
            )
        )

    # 1 executive summary
    ex = doc["executive_summary"]
    story += [_p("1. Executive summary", s.h1), _p(ex["text"], s.body, 6000), Spacer(1, 4)]
    if ex["findings_by_severity"]:
        story.append(
            _table(
                [
                    ["Severity", "Findings"],
                    *[[k, str(v)] for k, v in sorted(ex["findings_by_severity"].items())],
                ],
                [4 * cm, 3 * cm],
                s,
            )
        )

    # 2 target information
    auth = target["authorization"]
    story += [
        _p("2. Target information", s.h1),
        _table(
            [
                ["Field", "Value"],
                ["Target", f"{target['name']} ({target['target_id']})"],
                ["Base URL (lab)", target["base_url"]],
                [
                    "Environment / execution",
                    f"{target['environment']} / {target['execution_mode']}",
                ],
                [
                    "Authorization",
                    f"{auth['authorization_id']} by {auth['authorized_by']}, "
                    f"valid {auth['valid_from']} to {auth['valid_until']}",
                ],
                ["Allowed categories", ", ".join(auth["allowed_categories"])],
                [
                    "Scope",
                    "; ".join(
                        f"{k}: {', '.join(map(str, v)) if isinstance(v, list) else v}"
                        for k, v in target["scope"].items()
                        if v
                    ),
                ],
                [
                    "Endpoints",
                    "; ".join(f"{e['ref']} {e['method']} {e['path']}" for e in target["endpoints"]),
                ],
            ],
            [4.2 * cm, width - 4.2 * cm],
            s,
        ),
    ]

    # 3 agent workflow
    wf = doc["agent_workflow"]
    rows = [["#", "Agent", "Status", "Duration (s)", "LLM calls", "Output summary / error"]]
    for a in wf["agents"]:
        detail = a["output_summary"] or ""
        if a.get("error"):
            detail = f"{detail} ERROR [{a['error']['code']}] {a['error']['message'] or ''}".strip()
        rows.append(
            [
                str(a["step"]),
                a["title"],
                a["status"],
                _fmt(a["duration_s"], 1),
                str(a["llm_calls"]),
                detail or "-",
            ]
        )
    approval = wf["approval"]
    decision = approval.get("decision") or {}
    story += [
        _p("3. Agent workflow", s.h1),
        _table(rows, [0.7 * cm, 4 * cm, 2 * cm, 1.9 * cm, 1.5 * cm, width - 10.1 * cm], s),
        Spacer(1, 4),
        _p(
            f"Human approval: {approval['status']}"
            + (
                f" by {decision.get('approver')} at {decision.get('decided_at')}"
                if decision
                else ""
            ),
            s.body,
        ),
    ]
    if wf.get("executor_fallback"):
        story.append(_p(f"Executor: {wf['executor_fallback']}", s.small))

    # 4 findings
    story.append(_p("4. Security findings", s.h1))
    findings = doc["security_findings"]
    if not findings:
        story.append(_p("No findings were recorded for this scan.", s.body))
    else:
        story.append(
            _table(
                [["Ref", "Severity", "Category", "Endpoint", "Classification", "CVSS"]]
                + [
                    [
                        f["ref"],
                        f["severity"],
                        f["category"],
                        f"{f['method']} {f['path']}",
                        f["classification"],
                        _fmt(f["cvss_score"], 1),
                    ]
                    for f in findings
                ],
                [1.2 * cm, 1.8 * cm, 2.4 * cm, width - 10.4 * cm, 2.6 * cm, 1.2 * cm],
                s,
            )
        )
        for f in findings:
            story.append(
                KeepTogether(
                    [
                        _p(f"{f['ref']} - {f['title']}", s.h2),
                        _p(f"Reasoning: {f['reasoning']}", s.body),
                        _p(f"Remediation: {f['remediation']}", s.body),
                        _p(
                            f"Tests: {', '.join(f['test_refs'])}  -  "
                            f"evidence: {', '.join(f['evidence_refs'])}",
                            s.small,
                        ),
                    ]
                )
            )

    # 5 evidence
    story.append(_p("5. Evidence", s.h1))
    if not doc["evidence"]:
        story.append(_p("No evidence is attached to findings.", s.body))
    for e in doc["evidence"]:
        story += [
            _p(
                f"{e['ref']} ({e['kind']}) test {e.get('test_ref') or '-'} "
                f"endpoint {e.get('endpoint_ref') or '-'} "
                f"- HTTP {e.get('status_code')}",
                s.h2,
            ),
            Preformatted(_clean(e.get("response_excerpt") or "", 900), s.mono, maxLineLength=110),
        ]

    # 6 ZAP
    story.append(_p("6. OWASP ZAP results", s.h1))
    zap = doc["zap_results"]
    if not zap.get("available"):
        story.append(_p(zap.get("reason", "not available"), s.body))
    else:
        req = zap["requests"]
        story.append(
            _p(
                f"Run {zap['run_id']} ({zap['mode']}), {zap['started_at']} - {zap['finished_at']}: "
                f"{req['sent']} requests sent, {req['refused']} refused by the scope rules.",
                s.body,
            )
        )
        story.append(
            _table(
                [["Ref", "Risk", "Alert", "Endpoint", "CWE", "Count"]]
                + [
                    [
                        a["alert_ref"],
                        a["risk"],
                        a["name"],
                        f"{a['method']} {a['path']}",
                        _fmt(a["cwe_id"]),
                        str(a["occurrences"]),
                    ]
                    for a in zap["alerts"]
                ],
                [1.1 * cm, 2 * cm, 5.4 * cm, width - 11.2 * cm, 1.3 * cm, 1.4 * cm],
                s,
            )
        )

    # 7 comparative evaluation
    story.append(_p("7. Comparative evaluation (AI multi-agent system vs OWASP ZAP)", s.h1))
    comp = doc["comparative_evaluation"]
    if not comp.get("available"):
        story.append(_p(f"Not available: {comp.get('reason', 'no data')}", s.body))
    else:
        gt = comp["ground_truth"]
        verified = sum(1 for u in gt["units"] if u["verified"])
        story.append(
            _p(
                f"Ground truth {gt['id']} v{gt['version']} ({gt['completeness']}): "
                f"{len(gt['units'])} units, "
                f"{verified} empirically verified. Matching level: {comp['level']}.",
                s.body,
            )
        )
        rows = [
            [
                "System",
                "Provenance",
                "TP",
                "FP",
                "FN",
                "TN",
                "Precision",
                "Recall",
                "F1",
                "Time (s)",
            ]
        ]
        for name in ("ai", "zap"):
            sysm = comp["systems"].get(name, {})
            label = "AI multi-agent" if name == "ai" else "OWASP ZAP"
            if not sysm.get("available"):
                rows.append(
                    [label, "-", "-", "-", "-", "-", "-", "-", "-", sysm.get("reason", "not run")]
                )
                continue
            c, sc = sysm["confusion"], sysm["scores"]
            rows.append(
                [
                    label,
                    sysm["provenance"],
                    str(c["tp"]),
                    str(c["fp"]),
                    str(c["fn"]),
                    str(c["tn"]),
                    _fmt(sc["precision"]),
                    _fmt(sc["recall"]),
                    _fmt(sc["f1"]),
                    _fmt(sysm["duration_s"], 1),
                ]
            )
        story.append(
            _table(
                rows,
                [
                    2.6 * cm,
                    1.8 * cm,
                    0.9 * cm,
                    0.9 * cm,
                    0.9 * cm,
                    0.9 * cm,
                    1.6 * cm,
                    1.4 * cm,
                    1.2 * cm,
                    width - 12.2 * cm,
                ],
                s,
            )
        )
        chart = _scores_chart(comp["systems"])
        if chart is not None:
            story += [Spacer(1, 6), chart]
        for name in ("ai", "zap"):
            sysm = comp["systems"].get(name, {})
            if sysm.get("available"):
                c = sysm["confusion"]
                story.append(
                    KeepTogether(
                        [
                            _p(
                                "Confusion matrix - "
                                + ("AI multi-agent" if name == "ai" else "OWASP ZAP"),
                                s.h2,
                            ),
                            _table(
                                [
                                    ["", "Vulnerable (GT)", "Secure (GT)"],
                                    ["Reported", f"TP {c['tp']}", f"FP {c['fp']}"],
                                    [
                                        "Not reported",
                                        f"FN {c['fn']} ({c['fn_untested']} untested)",
                                        f"TN {c['tn']} ({c['untested_negatives']} "
                                        "untested, not counted)",
                                    ],
                                ],
                                [3 * cm, 5 * cm, 6 * cm],
                                s,
                            ),
                            _p(
                                f"Duplicates merged: {c['duplicates']}; unverified detections "
                                f"(partial ground truth): {c['unverified']}.",
                                s.small,
                            ),
                        ]
                    )
                )

    # 8 recommendations
    story.append(_p("8. Recommendations", s.h1))
    recs = doc["recommendations"]
    if not recs:
        story.append(_p("No recommendations: no findings were reported.", s.body))
    else:
        story.append(
            _table(
                [["Priority", "Action", "Findings"]]
                + [
                    [
                        str(r.get("priority") or "-"),
                        r.get("action") or "-",
                        ", ".join(r.get("finding_refs") or []),
                    ]
                    for r in recs
                ],
                [2.4 * cm, width - 4.8 * cm, 2.4 * cm],
                s,
            )
        )

    def footer(canvas: Any, _doc: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        note = (
            "SIMULATED - not an experimental result"
            if prov["simulated"]
            else "Isolated laboratory assessment"
        )
        canvas.drawString(1.7 * cm, 1 * cm, f"{doc['scan_id']}  |  {note}")
        canvas.drawRightString(A4[0] - 1.7 * cm, 1 * cm, f"page {canvas.getPageNumber()}")
        canvas.restoreState()

    pdf.build(story, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()
