from __future__ import annotations

import pytest

from aisec_worker.agents.report_generator import build_report_input, generate_report
from support.builders import shop_verified_findings

pytestmark = pytest.mark.integration


@pytest.mark.timeout(900)
def test_report_generator_writes_verified_report(live_runner) -> None:
    data = build_report_input(
        shop_verified_findings(),
        report_title="Lab Shop API assessment",
        target_name="juice-shop (lab)",
        scan_id="live-scan-1",
    )
    report = generate_report(live_runner, data)

    assert {n.finding_ref for n in report.narrative.finding_narratives} == {"F01", "F02"}
    assert "### F01:" in report.markdown and "### F02:" in report.markdown
    assert "<script>" not in report.markdown
