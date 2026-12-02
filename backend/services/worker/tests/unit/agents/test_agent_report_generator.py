"""Agent 7: Report Generator Agent."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from aisec_worker.agents.report_generator import (
    REPORT_GENERATOR,
    build_report_input,
    generate_report,
)
from aisec_worker.contracts.report import ReportInput, ReportNarrative, SecurityReport
from aisec_worker.errors import GuardrailRejectedError
from support.builders import shop_verified_findings


def _input() -> ReportInput:
    return build_report_input(
        shop_verified_findings(),
        report_title="Lab Shop API assessment",
        target_name="juice-shop (lab)",
        scan_id="scan-001",
        generated_at=datetime(2026, 12, 1, 12, 0, tzinfo=UTC),
    )


def _narrative(**kw: Any) -> str:
    data: dict[str, Any] = {
        "executive_summary": "The API lets one user read another user's account and exposes a "
        "password field. Fix object-level authorization first.",
        "scope_and_methodology": "Isolated authorized lab; OWASP API Security Top 10 (2023).",
        "finding_narratives": [
            {
                "finding_ref": "F01",
                "narrative": "Object-level authorization is missing.",
                "business_impact": "Account data of every customer can be read.",
                "remediation_steps": ["Check object ownership on every request."],
            },
            {
                "finding_ref": "F02",
                "narrative": "A password field is returned.",
                "business_impact": "Credential hashes may leak.",
                "remediation_steps": ["Remove credential fields from responses."],
            },
        ],
        "remediation_roadmap": [
            {"horizon": "immediate", "action": "Add ownership checks.", "finding_refs": ["F01"]},
            {"horizon": "short_term", "action": "Filter response fields.", "finding_refs": ["F02"]},
        ],
        "conclusion": "Two weaknesses need attention, starting with authorization.",
    }
    data.update(kw)
    return json.dumps(data)


def test_definition_matches_specification() -> None:
    p = REPORT_GENERATOR.persona
    assert p["role"] == "Security Reporting Specialist"
    assert p["goal"].startswith("Generate structured security reports from verified findings")
    assert REPORT_GENERATOR.profile.allowed_tools == frozenset()
    assert REPORT_GENERATOR.output_model is ReportNarrative


def test_report_input_contains_only_verified_reportable_findings() -> None:
    data = _input()
    assert [f.ref for f in data.findings] == ["F01", "F02"]  # false positive excluded
    assert data.metrics.total_findings == 3
    assert data.metrics.reported_findings == 2
    assert data.metrics.by_classification == {"confirmed": 1, "potential": 1, "false_positive": 1}
    assert data.metrics.by_severity == {"high": 1, "medium": 1}


def test_generates_report_with_escaped_untrusted_content(make_runner) -> None:
    report = generate_report(make_runner([_narrative()]), _input())
    assert isinstance(report, SecurityReport)
    md = report.markdown
    assert "## Executive summary" in md and "### F01:" in md and "### F02:" in md
    assert "<script>" not in md and "&lt;script&gt;" in md  # finding title came from target data
    assert "(CVSS 7.1)" in md  # score from code, not from the model


def test_count_claims_must_match_metrics(make_runner, llm) -> None:
    wrong = _narrative(
        executive_summary="We found 7 critical vulnerabilities and 12 issues overall."
    )
    report = generate_report(make_runner([wrong, _narrative()]), _input())
    feedback = llm.prompts[1]
    assert "says 7 critical but the metrics show 0" in feedback
    assert "the count 12 does not appear in the metrics" in feedback
    assert report.narrative.executive_summary.startswith("The API lets")


def test_html_and_links_are_rejected(make_runner, llm) -> None:
    sneaky = _narrative(conclusion='See <a href="https://evil.example">details</a>.')
    generate_report(make_runner([sneaky, _narrative()]), _input())
    assert "plain text only" in llm.prompts[1]


def test_every_reported_finding_needs_exactly_one_narrative(make_runner) -> None:
    missing = json.loads(_narrative())
    missing["finding_narratives"] = missing["finding_narratives"][:1]
    runner = make_runner([json.dumps(missing)] * 3)
    with pytest.raises(GuardrailRejectedError, match=r"Missing finding narratives for \['F02'\]"):
        generate_report(runner, _input())
