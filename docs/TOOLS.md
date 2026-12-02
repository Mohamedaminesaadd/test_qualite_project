# Specialised Agent Tools

| | |
|---|---|
| **Code** | `backend/services/worker/src/aisec_worker/agents/tools/` (one module per tool) |
| **Logic behind the tools** | `analysis/endpoint.py`, `detectors/`, `policy/`, `zap/`, `catalogue/`, `openapi/` |
| **Assignment to agents** | `agents/permissions.py` (frozen profiles) → `agents/tools/toolkit.py` |
| **Tests** | `tests/unit/tools/` (one file per tool, plus `test_tool_common.py`) |

## 1. The six tools

| Tool (module) | CrewAI name | Used by | What it returns |
|---|---|---|---|
| `OpenAPIParserTool` (`openapi_parser.py`) | `openapi_parser` | Recon | Views of the registered API description: overview, paged operations, one operation in full (parameters, request schema fields and content types, responses, authentication), security schemes |
| `EndpointAnalysisTool` (`endpoint_analysis.py`) | `endpoint_analysis` | Security Analyst | Characteristics of one in-scope endpoint: state-changing, object identifiers, URL/file/privilege/paging/free-text inputs, sensitive operations, sensitive response fields, OWASP 2023 category hints with reasons |
| `SafeTestCatalogTool` (`safe_test_catalog.py`) | `safe_test_catalog` | Test Designer, Payload Validator | Predefined non-destructive templates: technique ids, descriptions, methods, detectors, constraints, payload **references** (values withheld) |
| `SecurityPolicyTool` (`security_policy.py`) | `security_policy` | Test Designer, Payload Validator | `PolicyDecision`: allowed or not, with a rule id and reason for every violation (target, authorization, category, endpoint, catalogue) |
| `EvidenceAnalysisTool` (`evidence_analysis.py`) | `evidence_analysis` | Result Analyzer | Structured indicators in a sanitised response: database errors, stack traces, credential material, sensitive fields, personal data, internal addresses, marker reflection, header and CORS issues, version disclosure, differences from the baseline |
| `ZAPResultsTool` (`zap_results.py`) | `zap_results` | Result Analyzer | Normalised OWASP ZAP alerts for the scan: risk, confidence, CWE, endpoint ref, parameter, redacted evidence; filterable, paged |

The Report Generator has no tools. The Executor keeps its four side-effecting tools (`agents/tools/execution.py`), which reach only the execution service.

## 2. Guarantees shared by every tool

| Requirement | Implementation |
|---|---|
| Operate within the approved lab scope | Tools are bound by code to a `ToolContext` holding the `LabScope` (scan, lab target, authorization). A context cannot even be created for a pending, revoked or expired authorization. **Every call re-reads the authorization** (`AuthorizationSource`), so a revocation or expiry stops all tools mid-run (`authorization_inactive`). |
| No direct network access for the LLM | No tool performs network I/O. Arguments are identifiers (`E02`, `X03`, `spec_id`), enums and bounded values. A test asserts that no tool has an argument named `url`, `host`, `path`, `file`, `command` and so on, and that every string argument is bounded by `maxLength`, a pattern or an enum. Outputs never contain hosts (servers stripped, ZAP alerts reduced to paths). ZAP alerts arrive through the gateway's signed **read-only GET**. The static source scan still allows network clients only in the Ollama health client and the gateway client. |
| Validate all inputs | Pydantic `args_schema` with `extra="forbid"`, patterns for identifiers, enums, and range limits. `_run` re-validates whatever CrewAI passes. Identifiers must exist in the run's data, or the call returns `out_of_scope`. |
| Error handling | Errors are **returned** as `{"ok": false, "error": {"code", "message"}}` so the agent can correct its call. They are never raised into CrewAI. Unexpected exceptions become `internal_error` without internals in the message. |
| Logging | One structured `tool.call` record per call: tool, owning agent, scan, outcome code, duration, and argument *names*. Argument values may contain payloads and are never logged. Internal errors are logged with a traceback. |
| Bounded use | Per-tool call budget per run (`max_calls_per_tool`, default 10) → `call_limit`. Agents with tools get at most 10 iterations. |
| Ownership | Each tool is issued to one agent (`owner_key`). The permission check before every run refuses a tool held by an agent whose frozen profile does not list it, or that was issued to another agent. |
| CrewAI conventions | `BaseTool` subclasses with `name`, `description`, `args_schema` and `_run`. They return JSON strings. Typed access from code goes through `tool.invoke(...)`, which returns a `ToolOutcome`. Results are never served from CrewAI's tool cache. |

### Error codes

| Code | Meaning |
|---|---|
| `invalid_input` | Arguments failed the schema (unknown field, bad identifier, out-of-range value, missing conditional field) |
| `out_of_scope` | Identifier not in this run (unknown endpoint, evidence or spec) |
| `not_found` | Valid identifier, but no such item (e.g. an unusable catalogue template) |
| `authorization_inactive` | The lab authorization is no longer approved or valid; every tool refuses |
| `call_limit` | Per-run budget for this tool exhausted |
| `catalogue_unavailable` | No safe testing catalogue loaded (fail closed) |
| `source_unavailable` | ZAP results cannot be read (gateway down or no source configured) |
| `untrusted_input_rejected` | The registered API description was rejected by the safe parser |
| `internal_error` | Unexpected failure, contained and logged |

## 3. Tool specifications

### OpenAPIParserTool

- **Input** `OpenAPIParserInput {spec_id (registered id), view: overview|operations|operation|security, operation_ref?, offset, limit ≤ 25}`.
- **Output** `OpenAPIParserOutput` with the section for the view.
- **Parsing** JSON and YAML through `aisec_worker.openapi.parse_openapi`:
  - size limit; `yaml.safe_load` only
  - node budget and depth limits (YAML alias bombs and self-referencing anchors stay bounded)
  - local `$ref` only; external references are **never fetched**
  - server URLs removed; text sanitised; prompt-injection text flagged in `warnings`
- **Scope** Specs are registered into the context by code at import time. The model cannot supply a path, URL or content.

### EndpointAnalysisTool

- **Input** `{endpoint_ref}`.
- **Output** `EndpointCharacteristics`.
- **Rules** are explainable (`analysis/endpoint.py`). Each category hint lists the reasons that triggered it, for example: object id in the path of an authenticated endpoint → API1 high; several sensitive response fields or privilege fields accepted → API3; admin path → API5; URL-like input → API7; free-text input → API8; legacy version segment → API9. Hints suggest where to look; the agent decides.

### SafeTestCatalogTool

- **Input** `{action: list|get, category?, method?, endpoint_ref?, technique_id?, offset, limit}`.
- **Output** `SafeTestCatalogOutput` (catalogue id and version, then a template list or one template).
- **Never generates instructions.** It only returns entries of the independently maintained catalogue (`policies/safe-testing-catalogue.yaml`). Disabled and destructive techniques are invisible, and payload values are withheld (`payload_ref` plus description only; the gateway resolves values).

### SecurityPolicyTool

- **Input** `{target_id, endpoint_ref, category, technique_id, auth_profile, mutations ≤ 10, detectors, test_ref}`.
- **Output** `PolicyDecision {allowed, violations[{rule_id, message}], authorization_id, authorization_valid_until, catalogue_version, checked_at}`.
- **Checks**
  - `POLICY-TARGET-NOT-AUTHORIZED`: the target id is not this scan's lab target
  - `POLICY-AUTHORIZATION-INACTIVE`: the authorization is not approved, not valid yet, expired or gone
  - `POLICY-CATEGORY-NOT-AUTHORIZED`: the category is not covered by the authorization
  - `POLICY-ENDPOINT-OUT-OF-SCOPE`: the endpoint is not in the inventory
  - every catalogue rule (`CAT-*`, `PAYLOAD-*`)
- **Advisory only.** The tool changes nothing and cannot approve a test. `validate_test_plan(..., tool_context=...)` runs the same `SecurityPolicy` deterministically, before the agent's review, as the authority.

### EvidenceAnalysisTool

- **Input** `{evidence_ref, baseline_ref?}` (the baseline must be a baseline item, and different from the evidence item).
- **Output** `EvidenceObservations {indicators[{type, strength, detail, snippet, related_detector}], strongest, unredacted_secrets_found, …}`.
- **Sanitisation** Snippets are redacted again: JWTs, bearer tokens, secret key/value pairs, hex and bcrypt hashes, AWS keys, private keys. Redaction markers are recognised as credential material, so already-redacted evidence stays analysable.

### ZAPResultsTool

- **Input** `{min_risk, endpoint_ref?, offset, limit ≤ 50}`.
- **Output** `ZapResultsOutput {alerts[ZapAlert], total_matching, total_in_scope, dropped_out_of_scope, next_offset}`.
- **Normalisation** (`zap/normalize.py`):
  - alerts for hosts outside the lab target are dropped and counted
  - URLs become paths matched to inventory endpoint refs; query values are discarded
  - ZAP's attack strings are omitted (`attack_used: true` only)
  - evidence and text are redacted and bounded
  - duplicates are merged with occurrence counts, sorted by risk
- **Never initiates scans.** Neither the tool nor any `ZapResultsSource` has a scan, spider, attack or configuration operation, and a test asserts it. The gateway source issues one signed GET to `/internal/v1/scans/{scan_id}/zap-alerts`.

## 4. Using tools with a local model: the trade-off

Tools are attached per run by passing a `ToolContext`:

```python
ctx = ToolContext(scope=lab_scope, authorizations=auth_source, catalogue=catalogue,
                  specs={"shop": spec_bytes}, inventory=inventory, evidence=evidence,
                  zap_source=GatewayZapResultsSource(gateway_client))
assessment = assess_risks(runner, SecurityAnalysisInput(endpoints=batch), tool_context=ctx)
```

Without a context, agents work from their prompt input alone. That is the default because:

- **Strict JSON decoding is off during tool loops.** In crewai 1.15.41 the agent executor withholds `response_model` while tools are attached (verified in `agent_executor.py`). The final answer is therefore not grammar-constrained; our guardrail parses and validates it, with feedback and retry on failure.
- **Each tool call costs one LLM round trip.** On this machine that is about 30–90 s on CPU.

Attach tools when the extra facts are worth it: large specs (paging instead of huge prompts), evidence-heavy analysis, or ZAP correlation.
