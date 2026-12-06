"""Agent output summaries cover every batch, not only the last one."""

from __future__ import annotations

from aisec_api.db.models import AgentExecution
from aisec_api.services.insights import merge_outputs, summarize_output


def _run(i: int, unit: str | None, output: dict | None) -> AgentExecution:  # type: ignore[type-arg]
    return AgentExecution(id=i, agent_key="recon", unit=unit, output=output)


def test_batches_are_merged_and_retries_count_once() -> None:
    runs = [
        _run(1, "batch-1", {"endpoints": [{"auth_required": True}, {"auth_required": False}]}),
        _run(2, "batch-2", None),  # failed attempt: no validated output
        _run(3, "batch-2", {"endpoints": [{"auth_required": True}] * 2}),
        _run(4, "batch-2", {"endpoints": [{"auth_required": True}] * 2}),  # retry of batch-2
        _run(5, "batch-3", {"endpoints": [{"auth_required": False}], "notes": "last"}),
    ]
    merged, units = merge_outputs(runs)
    assert units == 3 and merged is not None
    assert len(merged["endpoints"]) == 5 and merged["notes"] == "last"
    assert summarize_output("recon", merged, units) == (
        "5 endpoints inventoried (3 require authentication) across 3 batches"
    )


def test_single_run_and_no_output() -> None:
    one = [_run(1, None, {"risks": [{"category": "API1:2023"}]})]
    assert summarize_output("security_analyst", *merge_outputs(one)) == (
        "1 risks identified (API1:2023)"
    )
    assert merge_outputs([_run(1, "batch-1", None)]) == (None, 0)
    assert summarize_output("recon", *merge_outputs([])) is None
