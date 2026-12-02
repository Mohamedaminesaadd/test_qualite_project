from __future__ import annotations

import pytest

from aisec_worker.agents.result_analyzer import analyze_results
from support.builders import analysis_input

pytestmark = pytest.mark.integration


@pytest.mark.timeout(900)
def test_result_analyzer_classifies_with_evidence(live_runner) -> None:
    data = analysis_input()
    verified = analyze_results(live_runner, data)

    covered = {ref for v in verified for ref in v.finding.test_refs}
    assert covered == {"TC01", "TC02"}
    for v in verified:
        assert v.finding.classification in {
            "confirmed",
            "potential",
            "false_positive",
            "inconclusive",
        }
        if v.finding.classification == "confirmed":
            assert v.strongest_signal in {"medium", "strong"}
