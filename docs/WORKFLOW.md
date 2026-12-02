# The Multi-Agent Security Testing Workflow

| | |
|---|---|
| **Code** | `backend/services/worker/src/aisec_worker/workflow/` |
| **Entry point** | `SecurityTestingCampaign` (`campaign.py`): `plan()` → `approve()` → `execute()` |
| **Stage graph** | `workflow/stages.py` (`STAGES`) |
| **Demo** | `aisec-worker campaign plan / approve / execute / status / demo` on the bundled **mock** Library API, with simulated execution |
| **Tests** | `tests/workflow/` (complete workflow, offline) and `tests/integration/test_live_campaign.py` (local model) |

## 1. The eight steps

```mermaid
flowchart LR
  subgraph P[PlanningFlow]
    A[0 preflight] --> B[1 Recon Agent<br/>APIInventory]
    B --> C[2 Security Analyst<br/>SecurityRiskAssessment]
    C --> D[3 Test Scenario Generator<br/>TestScenarioCollection]
    D --> E[4 Payload Validator<br/>ValidatedTestCollection]
    E --> F[5 Security Policy<br/>PolicyGateResult]
    F --> G[5 Approval request<br/>plan hash]
  end
  G -. human decision<br/>outside any LLM .-> H
  subgraph X[ExecutionFlow]
    H[5 Execution authorization<br/>verify approval + policy] --> I[6 Executor Agent<br/>TestExecutionResults]
    I --> J[7 Result Analyzer<br/>SecurityFindings]
    J --> K[8 Report Generator<br/>SecurityAssessmentReport]
  end
```

| Step | Stage (Flow method) | Performed by | Depends on | Output | Independent unit |
|---|---|---|---|---|---|
| 0 | `preflight` | code | none | (checks) | |
| 1 | `reconnaissance` | API Reconnaissance Agent | preflight | `APIInventory` | batch of operations |
| 2 | `risk_analysis` | Security Analyst Agent | reconnaissance | `SecurityRiskAssessment` | batch of endpoints |
| 3 | `test_design` | Test Scenario Generator Agent | reconnaissance, risk_analysis | `TestScenarioCollection` | batch of endpoints |
| 4 | `payload_validation` | Payload Validator Agent, with catalogue and policy checks first | test_design | `ValidatedTestCollection` | |
| 5 | `policy_gate` | **deterministic security policy** | payload_validation | `PolicyGateResult` | |
| 5 | `approval_request` | code; awaits a **human** | policy_gate | `ApprovalRequest` | |
| 5 | `execution_authorization` | code: verifies the human approval and re-runs the policy | approval_request | (gate) | |
| 6 | `test_execution` | Security Test Executor Agent → isolated testing service | execution_authorization | `TestExecutionResults` | |
| 7 | `result_analysis` | Result Analyzer Agent | test_execution | `SecurityFindings` | endpoint |
| 8 | `report_generation` | Report Generator Agent | result_analysis | `SecurityAssessmentReport` | |

## 2. How the CrewAI requirements are met

| Requirement | Implementation |
|---|---|
| Agents defined separately | One module per agent (`agents/<agent>.py`). Personas in `agents/config/agents.yaml`. Frozen security profiles in `agents/permissions.py`. |
| Tasks defined separately | Prompts and expected outputs in `agents/config/tasks.yaml`. Each agent's typed input, output and guardrail in its `AgentDefinition`. |
| Task dependencies | Each step is a CrewAI Flow method with `@listen` on its predecessor. The same dependencies are declared in `STAGES`, and a test asserts that every Flow method listens to a declared dependency and that each flow starts where the graph says. |
| Sequential process | Every agent step runs a single-agent `Crew(process=Process.sequential)`. The Flows run the steps one after another. |
| Structured outputs | Every agent returns a strict Pydantic model (`output_pydantic`, grammar-constrained on Ollama, checked by a guardrail). Every stage stores a typed artifact. |
| Context shared through typed data | `ScanState` (the Flow state) holds typed artifacts. Each stage builds the next agent's typed input from them, e.g. `TestDesignInput(endpoints=…, risks=…)`. No stage reads another agent's free text. |
| Execution logging | `workflow.stage_started/completed/failed` and `workflow.unit_failed` events, plus every CrewAI event (task, LLM call, guardrail). All carry `scan_id`, `stage` and `unit`. Each stage also leaves a `StageRecord` (status, attempts, timings, error code, note) in the state. |
| Handling agent failures | Failed batches or endpoints are skipped while their share stays ≤ `MAX_FAILED_BATCH_RATIO` (34%), and recorded. The Executor agent's failure switches to the **deterministic runner** (same service, same approved tests). Validation never skips: it fails closed. Security refusals are never worked around. |
| Retry limits | Per unit of agent work: `STAGE_MAX_ATTEMPTS` (2) × CrewAI guardrail retries (`GUARDRAIL_MAX_RETRIES`, 2). Only transient failures are retried (guardrail exhaustion, schema failures, LLM timeout, LLM server error). Invalid input, permission violations, refusals and an unreachable model fail immediately. |
| Scan identifiers preserved | `scan_id` is in every artifact, every log line (bound contextvars, carried into CrewAI's event threads), the execution request and service, every evidence item's run, the report and the plan hash. |
| Ready for parallel analysis | `parallel_unit` in `STAGES` marks independent work. Units go through a `BatchRunner`: `SequentialBatchRunner` today (a single local Ollama serves one request at a time) and `ThreadPoolBatchRunner` when the backend can serve concurrent requests. A test shows both produce the same plan. |

**Why Flows around crews, rather than one crew with seven tasks?** CrewAI's task `context` passes the previous task's *text* into the next prompt. This workflow needs deterministic code *between* agents: the catalogue and policy gate, endpoint selection, ref renumbering, signal detection. It also needs a pause of hours or days for a human decision, and typed state that survives a restart. Flows provide exactly that, and each agent still runs as a CrewAI crew.

## 3. The LLM never controls execution permissions

1. **Which tests may run** is decided by code: the safe testing catalogue and the `SecurityPolicy` (authorized target, active authorization, category coverage, endpoint in scope). The Payload Validator agent can only reject or escalate.
2. **Whether anything runs** is decided by a **human**. `approval_request` stores an `ApprovalRequest` whose `plan_sha256` covers the scan, target, authorization, catalogue hash and each test's content hash. The approver must be a person: agent identities (`executor`, `llm`, `system`, …) are refused.
3. **Before execution**, `execution_authorization` re-verifies everything in code:
   - a decision exists and says approved
   - it is bound to the plan that was submitted, and the current plan still has the same hash (one edited character → refused)
   - it has not expired
   - the target authorization is still active
   - each test still passes the policy
4. **During execution** the Executor agent cannot choose tests, targets or payloads. The isolated testing service is created with the approved test counts only, and the agent's four tools take enums. A premature `execute()` is refused without touching the pending campaign. A rejected, expired, revoked or tampered campaign fails at the gate and is recorded.

## 4. Running it

```bash
cd backend/services/worker
# Steps 1-5 with the local model; ends AWAITING_APPROVAL and prints the plan + hash
aisec-worker campaign plan --scan-id demo-library-001
# A human approves exactly that plan (or --reject)
aisec-worker campaign approve --scan-id demo-library-001 --approver "<your name>" --plan-hash <hash>
# Steps 6-8 (simulated execution); writes out/campaigns/demo-library-001/report.md
aisec-worker campaign execute --scan-id demo-library-001
aisec-worker campaign status --scan-id demo-library-001 [--json]
# Or all in one terminal session, with an interactive approval prompt:
aisec-worker campaign demo
```

Smaller campaigns run faster on CPU: `CAMPAIGN_MAX_ENDPOINTS=2 CAMPAIGN_TESTS_PER_ENDPOINT=2`.

From Python:

```python
campaign = SecurityTestingCampaign(CampaignDeps(runner=..., catalogue=..., scope=lab_scope,
    authorizations=..., spec=spec_bytes, spec_name="api.yaml", store=FileCampaignStore(root),
    execution_service_factory=..., evidence_provider=...))
state = campaign.plan()                                      # AWAITING_APPROVAL
campaign.approve(approver="alice", plan_sha256=state.approval_request.plan_sha256)
state = campaign.execute()                                   # COMPLETED
print(state.report.markdown)
```

**The CLI demo executes no real security tests.** It uses `SimulatedExecutionService` plus `SimulatedEvidenceProvider`, answering for the mock Library API (`demo/mock-library-api.yaml`, behaviour in `demo/mock_lab.py`). Every simulated response is marked `x-aisec-simulated: true`.

`execution/lab.py` (`LabRuntime`) implements the same two interfaces through the deterministic enforcement layer and the `ControlledHttpExecutor` ([SECURITY.md](SECURITY.md)). It re-derives the human approval from the campaign store and runs every request through the payload, request, scope and rate policies. It refuses to open real connections until the security self-test has passed and `LAB_EXECUTION_ENABLED=true`. `tests/workflow/test_lab_execution.py` runs the complete workflow through it against a mock-transport lab.

## 5. Tests

| Test | What it proves |
|---|---|
| `tests/workflow/test_campaign_workflow.py` | The complete workflow with real CrewAI Flows and crews (mock brain, no model server):<br/>• all eight typed artifacts carry the scan id<br/>• typed context between steps<br/>• refusals: no approval, rejected, wrong hash, agent approver, tampered plan, revoked authorization, expired approval<br/>• the testing service receives only approved tests<br/>• validator rejections never execute; nothing-to-execute<br/>• retries within the limit and retry-limit exhaustion recorded<br/>• Executor fallback, tolerated endpoint failure<br/>• scan id in every log<br/>• plan / approve / execute across processes; no double planning |
| `tests/workflow/test_stage_graph.py` | Flows implement exactly the declared stages in dependency order, every specified step is covered, and the thread-pool runner gives the same plan as the sequential one |
| `tests/integration/test_live_campaign.py` | The same workflow end to end with the local Ollama model (`pytest -m integration`) |
| `tests/workflow/test_lab_execution.py` | The same workflow executing through `LabRuntime` and the `ControlledHttpExecutor` (every request policy-checked, pinned, audited); approval re-derived independently |
