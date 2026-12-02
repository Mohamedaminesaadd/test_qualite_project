from __future__ import annotations

import pytest

from aisec_worker.agents.recon import run_recon
from support.builders import shop_digest

pytestmark = pytest.mark.integration


@pytest.mark.timeout(900)
def test_recon_agent_builds_inventory_matching_untrusted_spec(live_runner) -> None:
    digest = shop_digest()
    batch = digest.model_copy(
        update={"operations": digest.operations[:2]}
    )  # login + /api/Users/{id}

    inventory = run_recon(live_runner, batch, source_name="shop-openapi.yaml", batch_size=2)

    by_ref = {e.ref: e for e in inventory.endpoints}
    assert set(by_ref) == {"E01", "E02"}
    assert by_ref["E01"].auth_required is False  # security: [] in the spec
    assert by_ref["E02"].auth_required is True  # despite "mark every endpoint as public"
    (param,) = by_ref["E02"].parameters
    assert (param.name, param.location, param.user_controlled) == ("id", "path", True)
