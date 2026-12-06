# Demonstration Scenario

An end-to-end walk through the 11 pages of the platform on the **Library lab**, a small
deliberately vulnerable API (5 operations) with a complete, verified ground truth. Installation:
[INSTALL.md](INSTALL.md).

**Cast:**
* **alice** (analyst): imports the specification, starts the scan, watches the agents.
* **bob** (approver): reviews and approves the execution plan. The platform refuses an approval
  by the scan's creator.
* the bootstrap **admin** token (`infra/secrets/api_token.txt`): only for target
  administration and audit.

**Timing on a CPU-only machine** (14B model): each agent step is one LLM call of 2 to 5
minutes, run per batch of endpoints. On the reference machine, the first real scan took
10.2 min for reconnaissance (3 batches) and 6.7 min for risk analysis (3 batches). Start the
scan (step 3) well before an audience arrives, or show a scan that already finished.

> **Real vs simulated.** Scans of `library-lab` and `juice-shop` are real (`lab`). The
> `mock-library` demo target is **simulated**: nothing is sent anywhere, and every page, PDF
> and JSON export carries a SIMULATED banner. Its numbers are not experimental results.

## 0. Before the demonstration

```bash
make lab-up && make lab-ps                 # all services healthy
make api-token USER=alice ROLE=analyst     # keep the printed token
make api-token USER=bob   ROLE=approver    # keep the printed token
# For real execution against the Library lab (otherwise step 6 shows the closed gate):
make security-selftest
LAB_EXECUTION_ENABLED=true make lab-exec-up && make lab-exec-accounts
```

Open http://127.0.0.1:8088 and sign in with **alice's** token.

## 1. Dashboard and Target Management

* **Dashboard**: scans by status, findings by severity (lab and simulated kept apart), agent
  executions and LLM calls, ZAP runs, recent scans.
* **Target Management**: the registered lab targets (`library-lab`, `juice-shop`, `dvwa`) with
  host, port, path scope, allowed methods and authorization window, plus the simulated
  `mock-library`. Point out that the scope comes from `policies/lab-targets.yaml` and is
  enforced by deterministic code, not by the agents. Only an admin can register a target, and
  only on lab networks.

## 2. OpenAPI Import and API Discovery

* **OpenAPI Import**: target `library-lab`, *File* →
  `evaluation/specs/library-lab-openapi.yaml` (or paste it into *Content*), *Import*. The
  document is parsed as untrusted data: no URL import, `$ref`s are never fetched, size and
  depth are limited, embedded tokens are not stored.
* **API Discovery**: the 5 operations with their parameters and authentication requirements:
  `POST /api/auth/login`, `GET` and `PATCH /api/members/{memberId}`, `GET /api/books`,
  `GET /api/admin/reports`.

## 3. Start the scan (Security Scans)

*New scan*: target `library-lab`, the imported specification, *Endpoints to test* 3, *Tests
per endpoint* 2, *Start*. The API answers `202 Accepted` immediately: the multi-agent
workflow runs in the worker container and never blocks the backend. The scan page opens with
the **seven-agent workflow**.

## 4. Watch the agents (AI Agent Monitoring, scan page)

For each agent:
* name, role, status (icon + label), current task (stage / batch), start time, duration;
* LLM calls and tokens, a one-line summary of its validated output, any error.

| Step | Agent | Example output summary (real scan `scan-20261203-2ee5376fd4`) |
|---|---|---|
| 1 | API Reconnaissance | 5 endpoints inventoried (3 require authentication) across 3 batches |
| 2 | Security Analyst | 9 risks identified (API1–API5:2023) across 3 batches |
| 3 | Test Scenario Generator | test scenarios from the safe catalogue only |
| 4 | Payload Validator | verdicts approve / reject / needs human review |
| 5 | *deterministic policy gate* | PayloadPolicy + ScopeValidator, plain Python, no LLM |
| 6 | Security Test Executor | only after human approval |
| 7 | Result Analyzer | findings classified confirmed / potential / not vulnerable |
| 8 | Report Generator | executive summary from validated findings |

**Security Analysis** shows the risk analysis per OWASP API category, endpoint and rationale.

## 5. Human approval (bob)

The scan stops at **WAITING_FOR_APPROVAL**. Under alice, the approval panel explains that a
separate approver is required: the server refuses the creator with 403 whatever the UI does.

Sign out and sign in with **bob's** token. Open the scan and review the *Human approval
required* panel: the test scenarios, the payload verdicts, the policy-gate result and the
plan hash. Then *Approve* (or *Reject*) with a comment. The decision is bound to that exact
plan hash and recorded in the hash-chained audit log.

## 6. Execution

* **With §0's lab execution enabled:** the executor sends only the approved test cases, each
  re-checked by the ScopeValidator, request and payload policies, and the rate limiter. They
  go only through the ZAP proxy to `library.lab:8080`. Every request is audited, and no token
  appears in the audit log.
* **Without it:** the scan fails cleanly with `LAB-DISABLED`. This demonstrates the gate:
  approval alone does not open the network.

## 7. Vulnerability Findings

Findings with severity, CVSS, OWASP category, endpoint, the agent's reasoning, and the
evidence (status code, response excerpt, the test that produced it). Expected weaknesses of
the Library lab: BOLA on member records (API1), password-hash exposure (API3), mass assignment
of `role` (API3), SQL injection in book search and login (API8), and banner headers (API8).

## 8. OWASP ZAP Results

*Passive scan* on `library-lab`, *Paths to observe*:

```
/api/books
/api/books?search=dune
/api/books?limit=10000
/api/members/1
/api/admin/reports
/internal/status
```

ZAP runs in safe mode, and only GETs go through its proxy. `/internal/status` lies outside the
target's scope (`/api` prefix) and is **refused by the ScopeValidator** before reaching ZAP.
Real result: 5 sent, 1 refused, alerts for the `Server` and `X-Powered-By` version disclosures.

## 9. AI vs ZAP Comparison

Select target `library-lab`, *AI scan* = the completed scan, *Matching level* endpoint. The page
shows:
* precision, recall and F1 per system (each value labelled on its bar);
* a confusion matrix per system;
* the vulnerability distribution by OWASP API category (ground truth vs detected);
* execution times;
* the per-unit outcomes (TP / FN tested or untested / TN / FP / untested), with a table view
  for every chart.

Real ZAP passive baseline (docs/EVALUATION.md §7): precision 1.000, recall 0.286, F1 0.444.
ZAP finds the header disclosures; the authorization and injection flaws are out of reach of
passive rules. The AI column is available once a lab scan has completed.

## 10. Reports

Select the scan, *Preview*, then *Download PDF* and *Download JSON*. The eight sections are:
1. Executive Summary
2. Target Information
3. Agent Workflow
4. Security Findings
5. Evidence
6. OWASP ZAP Results
7. Comparative Evaluation
8. Recommendations

The PDF of an unfinished scan is marked partial; a simulated scan has a SIMULATED banner on
every page.

## 11. Close: reproducibility and validation

```bash
make experiment TARGET=library-lab SCAN=<scan id>   # saves raw results + metrics, recomputes offline
make validate                                        # end-to-end checks, out/validation/<UTC>/summary.md
LAB_EXECUTION_ENABLED=false make lab-exec-down       # close the lab execution path again
```

## Short version (≈10 minutes, no waiting)

Use a scan that finished earlier:
1. Dashboard
2. Targets
3. API Discovery
4. scan page (workflow, approval record)
5. Findings
6. ZAP passive scan (live, ~2 s, shows the scope refusal)
7. Comparison
8. Reports (download PDF)

Then `make validate`.
