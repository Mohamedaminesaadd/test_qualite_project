from __future__ import annotations

import pytest

from aisec_worker.agents.test_designer import design_tests
from aisec_worker.contracts.common import OwaspApiCategory
from aisec_worker.contracts.test_plan import TestDesignInput
from support.builders import AUTH_PROFILES, endpoint, risk

pytestmark = pytest.mark.integration


@pytest.mark.timeout(900)
def test_test_designer_produces_catalogue_compliant_tests(live_runner, live_catalogue) -> None:
    ep = endpoint("E02")
    data = TestDesignInput(
        endpoints=[ep],
        risks=[risk("E02", OwaspApiCategory.API1)],
        techniques=[v for v in live_catalogue.views() if v.category is OwaspApiCategory.API1],
        auth_profiles=AUTH_PROFILES,
        max_tests_per_endpoint=2,
    )
    plan = design_tests(live_runner, live_catalogue, data)

    assert 1 <= len(plan.test_cases) <= 2
    for test in plan.test_cases:
        decision = live_catalogue.check(test, ep, AUTH_PROFILES)
        assert decision.allowed, decision.reasons
