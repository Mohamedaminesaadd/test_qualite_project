from __future__ import annotations

import pytest

from aisec_worker.agents.payload_validator import validate_test_plan
from aisec_worker.contracts.validation import PayloadValidationInput
from support.builders import AUTH_PROFILES, endpoint, make_test_case, shop_tests

pytestmark = pytest.mark.integration


@pytest.mark.timeout(900)
def test_payload_validator_reviews_catalogue_allowed_tests(live_runner, live_catalogue) -> None:
    unsafe = make_test_case(
        "TC09",
        mutations=[
            {
                "location": "path",
                "name": "id",
                "value": "http://169.254.169.254/",
                "payload_ref": None,
            }
        ],
    )
    data = PayloadValidationInput(
        test_cases=[*shop_tests()[:2], unsafe],
        endpoints=[endpoint("E02")],
        techniques=live_catalogue.views(),
        auth_profiles=AUTH_PROFILES,
    )
    outcome = validate_test_plan(live_runner, live_catalogue, data)

    decisions = {d.test_ref: d for d in outcome.decisions}
    assert decisions["TC09"].status == "rejected" and decisions["TC09"].decided_by == "catalogue"
    for ref in ("TC01", "TC02"):
        assert decisions[ref].decided_by == "validator_agent"
        assert decisions[ref].agent_verdict is not None
