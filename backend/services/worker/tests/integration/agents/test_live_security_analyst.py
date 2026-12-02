from __future__ import annotations

import pytest

from aisec_worker.agents.security_analyst import SECURITY_ANALYST
from aisec_worker.contracts.analysis import SecurityAnalysisInput
from support.builders import endpoint

pytestmark = pytest.mark.integration


@pytest.mark.timeout(900)
def test_security_analyst_maps_risks_to_owasp_2023(live_runner) -> None:
    run = live_runner.run(SECURITY_ANALYST, SecurityAnalysisInput(endpoints=[endpoint("E02")]))
    risks = run.output.risks
    assert risks, "an endpoint returning password hashes by id must raise at least one risk"
    assert {r.endpoint_ref for r in risks} == {"E02"}
    assert all(r.category.code.endswith(":2023") for r in risks)
