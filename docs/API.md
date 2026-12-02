# REST API: the Multi-Agent Workflow over HTTP

| | |
|---|---|
| **Code** | `backend/services/api/src/aisec_api/` |
| **Migrations** | `backend/services/api/migrations/` (Alembic), `alembic.ini` |
| **Worker** | `aisec_api/engine/` (`worker.py`, `runner.py`, `store.py`, `campaign.py`) |
| **Tests** | `backend/services/api/tests/`: 50 integration tests on real PostgreSQL |
| **Base URL in the lab** | `http://127.0.0.1:8088` (through the localhost portal) |

## 1. How a scan runs without blocking requests

```mermaid
sequenceDiagram
  participant C as Client
  participant A as FastAPI (async)
  participant DB as PostgreSQL
  participant W as Scan worker (CrewAI)
  participant O as Ollama (host)
  C->>A: POST /api/v1/scans
  A->>DB: security_scans (PENDING) + scan_jobs (plan, queued) + audit
  A-->>C: 202 Accepted, Location: /api/v1/scans/{id}
  W->>DB: claim job (FOR UPDATE SKIP LOCKED) → RUNNING
  loop steps 1-5, one crew per agent
    W->>DB: agent_executions (running)
    W->>O: LLM calls
    W->>DB: agent output, ScanState, projected artefacts
  end
  W->>DB: WAITING_FOR_APPROVAL (plan hash)
  C->>A: POST /api/v1/scans/{id}/approval (a different human)
  A->>DB: decision + scan_jobs (execute) → PENDING
  W->>DB: steps 6-8 → findings, evidence, report, comparison → COMPLETED
  C->>A: GET /api/v1/scans/{id}, /findings, /agents, /reports/{id}
```

- **The API never runs CrewAI.** Its image does not even contain it, which the build checks. Requests only read and write the database. Endpoints are `async` and use SQLAlchemy's async engine. Blocking work, such as OpenAPI parsing and ZAP calls, runs in a thread pool.
- **The scan worker** (`aisec-scan-worker`, Docker service `worker`) claims jobs with `SELECT … FOR UPDATE SKIP LOCKED`, so several workers can run safely. It executes the existing CrewAI Flows and records every status change.
  - It sends a heartbeat on each agent run; a job whose worker died is failed (`worker_lost`) when any worker starts.
  - For development and tests, `SCAN_WORKER=embedded` runs the same worker as a thread inside the API process.
- **Cancellation** sets a flag. The worker checks it before every agent run and stops the workflow (`ScanCancelled` is deliberately not retried, tolerated or turned into a fallback).

### Scan status

| Status | Meaning | Set by |
|---|---|---|
| `PENDING` | queued (a plan job, or an execute job after approval) | API |
| `RUNNING` | a worker is executing steps 1–5 or 6–8 | worker |
| `WAITING_FOR_APPROVAL` | plan ready; needs a human decision bound to `plan_sha256` | worker |
| `COMPLETED` | report generated, or nothing to execute | worker |
| `FAILED` | an agent, stage or the lab gate failed (`error_code`, `error_message`) | worker |
| `CANCELLED` | cancelled by its creator or an admin, or the plan was rejected | API or worker |

Terminal statuses (`COMPLETED`, `FAILED`, `CANCELLED`) are written once, by the worker (which knows about cancellation and error codes) or by the API (rejection, cancelling a queued scan). The workflow's own state saves only move a scan between `RUNNING` and `WAITING_FOR_APPROVAL`, so clients never see a transient outcome.

## 2. Endpoints

All `/api/v1` endpoints require `Authorization: Bearer <token>`. Every response carries `X-Request-ID`. Errors have the form `{"error": code, "message": …, "request_id": …}` and never contain stack traces.

| Method and path | Role | Purpose |
|---|---|---|
| `GET /health` | none | liveness |
| `GET /ready` | none | PostgreSQL, ZAP (and its mode), Ollama |
| `GET /api/v1/targets` | viewer | registered lab targets, their authorization window and imported specifications |
| `POST /api/v1/targets` | admin | register a lab target (deterministic `RegisteredTarget` rules; never a non-lab, public or platform network; no credentials) |
| `POST /api/v1/specifications/import` | analyst | import an OpenAPI 3 document **as content** (no URL import, `$ref`s never fetched); returns its endpoints |
| `POST /api/v1/scans` | analyst | start the multi-agent workflow: `202 Accepted` |
| `GET /api/v1/scans` | viewer | list (`status`, `target_id`, `limit`, `offset`) |
| `GET /api/v1/scans/{scan_id}` | viewer | status, phase, stages, approval request/decision, counts, error |
| `GET /api/v1/scans/{scan_id}/agents` | viewer | every agent execution (`include_output=true` for outputs) |
| `GET /api/v1/scans/{scan_id}/findings` | viewer | vulnerabilities with their evidence |
| `POST /api/v1/scans/{scan_id}/approval` | approver | approve or reject exactly the plan (`plan_sha256`); not by the scan's creator |
| `POST /api/v1/scans/{scan_id}/cancel` | analyst (creator) or admin | cancel |
| `GET /api/v1/reports/{scan_id}` | viewer | report (JSON or `?format=markdown`) plus the ZAP comparison |
| `GET /api/v1/audit-logs`, `GET /api/v1/audit-logs/verify` | admin | audit trail and chain verification |
| `GET /api/v1/zap/…`, `POST /api/v1/zap/targets/{id}/passive-scan` | viewer / analyst | ZAP restricted to registered targets (docs/LAB.md) |
| `POST /api/v1/zap/targets/{id}/active-scan` | admin | refused unless the reviewed configuration is pinned |

The approval and cancel endpoints are additions to the requested list. The workflow requires a human decision before execution (`WAITING_FOR_APPROVAL`), and scans need a way to stop.

### Example

```bash
H="Authorization: Bearer $(cat infra/secrets/api_token.txt)"      # bootstrap admin
B=http://127.0.0.1:8088/api/v1
curl -s -H "$H" $B/targets
SPEC=$(curl -s -H "$H" -X POST $B/specifications/import -H 'Content-Type: application/json' \
  -d "$(jq -n --rawfile c backend/services/worker/src/aisec_worker/demo/mock-library-api.yaml \
        '{target_id:"mock-library", name:"mock-library-api.yaml", content:$c}')" | jq .id)
SCAN=$(curl -s -H "$H" -X POST $B/scans -H 'Content-Type: application/json' \
  -d "{\"target_id\":\"mock-library\",\"specification_id\":$SPEC,
       \"options\":{\"campaign_max_endpoints\":2,\"campaign_tests_per_endpoint\":2}}" | jq -r .scan_id)
curl -s -H "$H" $B/scans/$SCAN | jq '{status, phase, stages: [.stages[].stage]}'
curl -s -H "$H" $B/scans/$SCAN/agents | jq '.[] | {agent_key, status, duration_s}'
# when WAITING_FOR_APPROVAL, a different person (role approver) approves the exact plan:
HASH=$(curl -s -H "$H" $B/scans/$SCAN | jq -r .approval_request.plan_sha256)
curl -s -H "Authorization: Bearer $APPROVER_TOKEN" -X POST $B/scans/$SCAN/approval \
  -H 'Content-Type: application/json' -d "{\"decision\":\"approved\",\"plan_sha256\":\"$HASH\"}"
curl -s -H "$H" "$B/reports/$SCAN?format=markdown"
```

Tokens for people are issued with the admin CLI. Each token is printed once and only its SHA-256 is stored:

```bash
docker compose -f infra/compose.yml exec api aisec-api-admin issue-token --user alice --role analyst
docker compose -f infra/compose.yml exec api aisec-api-admin issue-token --user bob --role approver
docker compose -f infra/compose.yml exec api aisec-api-admin revoke-tokens --user alice
docker compose -f infra/compose.yml exec api aisec-api-admin verify-audit
```

### Targets and execution

`policies/lab-targets.yaml` (Juice Shop, DVWA) is synchronised at startup with a rolling 30-day authorization. The simulated `mock-library` demo target is also registered unless `SEED_DEMO_TARGET=false`. Targets added with `POST /targets` are `lab` targets with an explicit authorization window.

**Planning (steps 1–5) works for every target.** Execution (steps 6–8) works as follows:

- **`simulated`** (the mock-library demo): in-memory execution and mock-lab evidence. Nothing is sent anywhere.
- **`lab`**: the execution gateway is not deployed yet. After approval the scan therefore fails with `LAB-DISABLED` while the lab gate is closed, or with `LAB-NO-GATEWAY` once it is open. Real lab traffic will go only through the gateway (docs/SECURITY.md).

## 3. Database (PostgreSQL, SQLAlchemy 2.0, Alembic)

| Model (table) | Holds |
|---|---|
| `Target` (`targets`) | registered lab target, validated registration, authorization window, execution mode (CHECK `environment = 'lab'`) |
| `ApiSpecification`, `ApiEndpoint` | imported document (tokens and keys redacted) and its parsed operations |
| `SecurityScan` (`security_scans`) | status, phase, options, timings, approval request and decision, plan hash, error, the workflow `ScanState` |
| `ScanJob` (`scan_jobs`) | the worker queue (plan/execute, claims, heartbeats) |
| `AgentExecution` | per agent run: stage, unit, status, timings, models, crew metrics, input hash and size, redacted output, error |
| `TestScenario` | each generated test, its catalogue and agent validation, policy rule ids, content hash, executable flag |
| `SecurityTestResult`, `Evidence` | executed tests and their (redacted) evidence, simulated flag |
| `Vulnerability` | verified findings (CVSS computed by code), evidence and test references |
| `ZapScanRun`, `ZapAlert` | passive ZAP runs and normalized alerts |
| `ComparisonResult` | AI findings against ZAP alerts for the same target (matched, AI-only, ZAP-only, agreement) |
| `SecurityReport` | report markdown, narrative and metrics |
| `User`, `ApiToken` | identities, roles, token **digests** with expiry and revocation |
| `AuditLog` | hash-chained audit trail |

**The schema is defined only by the migrations.** The tests run `alembic downgrade base && alembic upgrade head` on a fresh PostgreSQL, and `alembic check` reports no drift. In Docker, the `api` service applies them at start (`alembic upgrade head`). By hand:

```bash
cd backend/services/api
DATABASE_URL=postgresql+psycopg://aisec:…@host:5432/aisec alembic upgrade head
alembic revision --autogenerate -m "describe the change"    # after changing models.py
```

## 4. Security properties

- **Authentication.**
  - Every `/api/v1` endpoint requires a bearer token. Tokens are 256-bit random values, and only their SHA-256 digest is stored.
  - Expiry and revocation are honoured.
  - The bootstrap admin token comes from a Docker secret and is hashed into the database at startup.
- **Authorization.**
  - Roles are ordered: viewer < analyst < approver < admin.
  - A scan's creator cannot approve it (`REQUIRE_SEPARATE_APPROVER`, on by default), and the approver must be a named human, never an agent identity.
  - The approval is bound to the plan hash, expires, and is re-verified independently by the workflow before execution.
- **No plaintext secrets.**
  - No tokens are stored, only digests.
  - Targets have no credential fields; unknown fields are rejected.
  - Imported documents lose tokens and keys.
  - Evidence, agent outputs, scenario text and audit details are redacted before storage.
  - The database password and the tokens come from secret files.
- **Audit.** Every state change and every refusal is written as a hash-chained row in the same transaction as the change: scan created, approved, rejected or cancelled; worker transitions; target and specification imports; ZAP scans; authentication failures; role denials. `GET /api/v1/audit-logs/verify` detects edited rows.
- **Errors.**
  - Domain errors are 4xx with stable codes.
  - Enforcement refusals are 403 with the rule id.
  - Hostile specifications are 422; ZAP outages are 502; integrity conflicts are 409.
  - Anything unexpected is a 500 with only a request id.

## 5. Tests

`cd backend/services/api && pytest` (or `make test-api`) starts a disposable PostgreSQL container, or uses `AISEC_TEST_DATABASE_URL`. It migrates it with Alembic and runs the real FastAPI app with the real CrewAI Flows in the embedded worker; only the model is scripted.

| File | Covers |
|---|---|
| `test_auth_and_audit.py` | 401 on every endpoint; role checks with audited denials; expired and revoked tokens; tokens never in the database; chain verification and tamper detection; no tokens in audit details; request ids |
| `test_targets.py` | list (registry + demo); admin registration; non-lab, public, broad, platform-network and TRACE targets rejected; credentials and unknown fields refused; duplicates |
| `test_specifications.py` | import and endpoints; idempotent re-import; YAML tags, alias bombs, Swagger 2, empty or invalid documents; size limit; remote `$ref` never fetched; tokens redacted at rest; no URL import |
| `test_scans.py` | `202` then background planning; **creation does not block while the worker runs**; validation; inactive authorization; list filters and pagination; full approve → execute → findings → report (JSON and markdown); agent tracking with outputs; rejection; self-approval refused; role checks; cancel while pending and while running; agent failure → `FAILED`; lab targets plan but cannot execute; ZAP comparison |
| `test_zap_api.py` | ZAP health, status and alerts; passive scan persisted and audited; bounded input; active scan refused and audited; outage → 502 |
| `test_worker_queue.py` | concurrent workers never claim the same job; stale jobs are failed |
