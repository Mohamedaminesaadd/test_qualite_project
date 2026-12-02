"""The declared stage graph, the Flows that implement it, and parallel-ready batching."""

from __future__ import annotations

import threading
import time

from aisec_worker.workflow.execution import ExecutionFlow
from aisec_worker.workflow.planning import PlanningFlow
from aisec_worker.workflow.stages import (
    STAGE_BY_NAME,
    STAGES,
    SequentialBatchRunner,
    ThreadPoolBatchRunner,
    UnitResult,
)
from support.mock_brain import MockCrewBrain


def _flow_graph(flow_cls: type) -> dict[str, tuple[bool, str | None]]:
    graph = {}
    for name in vars(flow_cls):  # only steps this class defines (not CrewAI built-ins)
        definition = getattr(getattr(flow_cls, name), "__flow_method_definition__", None)
        if definition is not None:
            graph[name] = (bool(definition.start), definition.listen)
    return graph


def test_flows_implement_exactly_the_declared_stages_in_dependency_order() -> None:
    for flow_cls, flow_name in ((PlanningFlow, "planning"), (ExecutionFlow, "execution")):
        graph = _flow_graph(flow_cls)
        declared = [s.name for s in STAGES if s.flow == flow_name]
        assert set(graph) == set(declared), flow_name
        starts = [name for name, (is_start, _) in graph.items() if is_start]
        assert starts == [declared[0]]
        for name, (is_start, listens_to) in graph.items():
            if not is_start:
                assert listens_to in STAGE_BY_NAME[name].depends_on, (name, listens_to)


def test_every_step_of_the_specified_workflow_is_covered() -> None:
    steps = {s.step: s for s in STAGES if s.agent}
    assert [steps[i].agent for i in (1, 2, 3, 4, 6, 7, 8)] == [
        "recon", "security_analyst", "test_designer", "payload_validator",
        "executor", "result_analyzer", "report_generator",
    ]  # fmt: skip
    step5 = [s.name for s in STAGES if s.step == 5]
    assert step5 == ["policy_gate", "approval_request", "execution_authorization"]
    assert all(s.agent is None for s in STAGES if s.step == 5)  # policy and approval are code


def test_thread_pool_runner_runs_units_concurrently_and_keeps_order() -> None:
    active, peak = [0], [0]
    lock = threading.Lock()

    def unit(i: int) -> UnitResult[int]:
        with lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        time.sleep(0.05)
        with lock:
            active[0] -= 1
        return UnitResult(str(i), i * 10, None, 1, [])

    results = ThreadPoolBatchRunner(max_workers=4).map(unit, list(range(8)))
    assert [r.value for r in results] == [i * 10 for i in range(8)]
    assert peak[0] > 1
    assert [r.value for r in SequentialBatchRunner().map(unit, [1, 2])] == [10, 20]


def test_independent_analysis_batches_can_run_in_parallel(make_harness) -> None:
    """Same campaign with several analysis batches, sequential vs. thread pool: same plan."""
    small = {"recon_batch_size": 2, "analysis_batch_size": 2}
    sequential = make_harness("scan-seq", brain=MockCrewBrain(), **small).plan()
    parallel = make_harness(
        "scan-par", brain=MockCrewBrain(), batch_runner=ThreadPoolBatchRunner(3), **small
    ).plan()
    assert sequential.risk_assessment.batches == 3 == parallel.risk_assessment.batches

    def shape(state):  # type: ignore[no-untyped-def]
        return (
            [e.ref for e in state.inventory.endpoints],
            sorted((r.endpoint_ref, r.category.code) for r in state.risk_assessment.risks),
            [(t.endpoint_ref, t.technique_id) for t in state.policy_gate.executable],
        )

    assert shape(sequential) == shape(parallel)
