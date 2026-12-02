# aisec-worker — AI infrastructure (CrewAI + local Ollama)

The reasoning plane of the AI-Assisted API Security Testing Platform
(see [docs/ARCHITECTURE.md](../../../docs/ARCHITECTURE.md)). This package provides:

| Capability | Module |
|---|---|
| Configuration management (env + `.env`, validated, local-only guard) | `aisec_worker/config.py` |
| Structured logging (structlog; JSON or console; stdlib logs unified) | `aisec_worker/logging_setup.py` |
| LLM provider abstraction + Ollama provider + per-agent model resolution | `aisec_worker/llm/` |
| Connection / model / context-window / inference health checks | `aisec_worker/llm/ollama.py` |
| Typed error hierarchy + mapping of CrewAI/OpenAI/httpx failures | `aisec_worker/errors.py` |
| Execution logging (CrewAI event bus → logs + metrics) | `aisec_worker/observability/` |
| Instrumented crew runner (permission check, preflight, error mapping, output validation) | `aisec_worker/crews/runner.py` |
| **The seven specialised agents** (definitions, guardrails, runner): see [docs/AGENTS.md](../../../docs/AGENTS.md) | `aisec_worker/agents/` |
| Frozen per-agent security profiles + enforcement before every run | `aisec_worker/agents/permissions.py` |
| **Six specialised read-only tools** (OpenAPI parser, endpoint analysis, safe-test catalogue, security policy, evidence analysis, ZAP results): see [docs/TOOLS.md](../../../docs/TOOLS.md) | `aisec_worker/agents/tools/` |
| Lab scope, authorization source, deterministic security policy | `aisec_worker/contracts/scope.py`, `aisec_worker/policy/` |
| Endpoint characterisation, evidence detectors + redaction, ZAP normalisation | `aisec_worker/analysis/`, `aisec_worker/detectors/`, `aisec_worker/zap/` |
| Hostile-input-safe OpenAPI 3.x parser (imported specs are untrusted) | `aisec_worker/openapi/` |
| Safe testing catalogue loader + deterministic checks (catalogue file in `policies/`) | `aisec_worker/catalogue/` |
| Execution service interface, signed gateway client, simulation, deterministic fallback | `aisec_worker/execution/` |
| CVSS v3.1 calculator; deterministic Markdown report renderer | `aisec_worker/scoring/`, `aisec_worker/reporting/` |
| **Orchestrated seven-agent workflow** (CrewAI Flows, typed state, policy + human approval gate, retries, simulated execution): see [docs/WORKFLOW.md](../../../docs/WORKFLOW.md) | `aisec_worker/workflow/`, `aisec_worker/cli_campaign.py` |
| Demo crew: API Analyst → Security Analyst with Pydantic outputs + guardrails | `aisec_worker/crews/endpoint_review/` |

Everything runs locally. No paid or cloud API is used: the only LLM provider is
Ollama, remote Ollama hosts and Ollama "cloud" models are rejected by
configuration, and CrewAI telemetry and tracing are disabled before CrewAI is imported.

## Quick start

From the repository root (the `Makefile` wraps these):

```bash
make install                       # creates backend/.venv and installs aisec-worker[dev]
cp backend/services/worker/.env.example backend/services/worker/.env

# One-time: create a model whose context window is baked in (see "Why provision a model").
make provision-model BASE=qwen2.5:14b   # -> aisec-qwen2.5:14b-ctx8k
# then set OLLAMA_MODEL=aisec-qwen2.5:14b-ctx8k in backend/services/worker/.env

make health        # connectivity, model, capabilities, context window
make health-deep   # + a tiny inference probe (tokens/s)
make demo          # two-agent endpoint review on the bundled Juice Shop-style sample
make test          # unit tests (no Ollama needed)
make test-integration   # live tests against Ollama (slow on CPU: ~20-25 min)
make agents        # list the seven agents (role, goal, LLM, tools, schemas)
```

Single agents can be run on their own (the full workflow is a later phase):

```bash
aisec-worker digest tests/fixtures/shop-openapi.yaml           # safe parse, no LLM
aisec-worker agent recon --input tests/fixtures/shop-openapi.yaml
aisec-worker agent executor --input request.json --simulated-execution
```

Run commands directly with `backend/.venv/bin/aisec-worker <command>` from
`backend/services/worker/` (the `.env` file is read from the current directory).

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama server root (no `/v1`). Must be local/private unless `OLLAMA_ALLOW_REMOTE_HOST=true`. |
| `OLLAMA_MODEL` | **required** | Default model for every agent. Never hardcoded in agent definitions. |
| `OLLAMA_AGENT_MODELS` | `{}` | JSON per-agent overrides keyed by agent name, e.g. `{"security_analyst": "…"}`. |
| `OLLAMA_NUM_CTX` | `8192` | Context window the model must provide; also passed to CrewAI. |
| `OLLAMA_TEMPERATURE` / `OLLAMA_SEED` | `0.1` / `42` | Low-variance, reproducible output. |
| `OLLAMA_MAX_TOKENS` | `2048` | Cap per response. |
| `OLLAMA_REQUEST_TIMEOUT_S` | `300` | Per LLM request (CPU inference is slow). |
| `OLLAMA_MAX_RETRIES` | `1` | Transport-level retries. |
| `OLLAMA_HEALTH_TIMEOUT_S` | `5` | Per health-check request. |
| `LLM_PROVIDER` | `ollama` | Provider registry key (`llm/factory.py`). |
| `LOG_LEVEL` / `LOG_FORMAT` | `INFO` / `console` | `json` for one-object-per-line logs. |
| `GUARDRAIL_MAX_RETRIES` / `AGENT_MAX_ITER` | `2` / `3` | Bounded retries and agent loop iterations. |
| `OPENAPI_MAX_BYTES` / `RECON_BATCH_SIZE` | `2000000` / `6` | Untrusted spec size limit; operations per Recon run. |
| `SAFE_CATALOGUE_PATH` / `SAFE_CATALOGUE_SHA256` | nearest `policies/…yaml` / unset | Catalogue location; optional content pin (fail closed on mismatch). |
| `EXECUTION_SERVICE_URL` / `EXECUTION_SERVICE_KEY` / `…_KEY_ID` | unset | Internal execution gateway and its HMAC key (internal addresses only). |
| `EXECUTION_BATCH_SIZE` / `EXECUTION_MAX_TOOL_CALLS` | `10` / `12` | Tests per batch; Executor tool-call budget per run. |
| `LAB_EXECUTION_ENABLED` | `false` | Real lab requests; also needs a passing `aisec-worker security selftest` ([docs/SECURITY.md](../../../docs/SECURITY.md)). |
| `LAB_TARGETS_PATH` | nearest `policies/lab-targets.yaml` | Registered lab targets (the only reachable destinations). |
| `SECURITY_ATTESTATION_PATH` / `AUDIT_LOG_PATH` | `out/security/…` | Self-test attestation read by the lab gate; hash-chained audit log. |
| `CREDENTIAL_VAULT_PATH` / `CREDENTIAL_VAULT_KEY` (or `…_KEY_FILE`) | `out/security/vault.json` / unset | Encrypted synthetic accounts and their Fernet key (keep the key elsewhere). |
| `ZAP_API_URL` / `ZAP_PROXY_URL` | `http://127.0.0.1:8090` / same | OWASP ZAP API and proxy (local or private addresses only; the lab portal publishes them on localhost). |
| `ZAP_API_KEY` (or `ZAP_API_KEY_FILE`) | unset | ZAP API key, e.g. `../../../infra/secrets/zap_api_key.txt` ([docs/LAB.md](../../../docs/LAB.md)). |
| `ZAP_TIMEOUT_S` / `ZAP_PASSIVE_WAIT_S` | `15` / `120` | Per ZAP call; maximum wait for the passive-scan queue. |
| `ZAP_ACTIVE_SCAN_CONFIG_PATH` / `ZAP_ACTIVE_SCAN_CONFIG_SHA256` | `policies/zap-active-scan.yaml` / unset | Reviewed active-scan configuration and its pin. Unset or disabled: active scanning is refused. |

## The demonstration

`aisec-worker demo` reviews `GET /api/Users/{id}` (bundled sample in
`aisec_worker/demo/sample_endpoint.json`; pass `--endpoint-file` for your own):

1. **API Analyst** → `EndpointAnalysis`: purpose, authentication, parameter
   semantics, sensitive response fields, observations.
2. **Security Analyst** receives the validated analysis through task `context`
   → `SecurityEvaluation`: OWASP API Top 10 (2023) risks with evidence, a risk
   rating consistent with its score band, test ideas, remediations, and a review of
   the analysis (completeness score and gaps).

Each output goes through three layers: Ollama's grammar-constrained decoding
against the strict JSON schema, Pydantic validation, and a deterministic
guardrail that checks meaning (same endpoint, every parameter covered, no invented
path parameters, path/query/body parameters marked client-controlled, auth flag
matching the spec, score inside its severity band, no duplicate risks). The OWASP
category list in the prompt carries a one-line scope for each 2023 category,
because local models often remember the 2019 list. Guardrail failures are sent back
to the agent and retried a bounded number of times. Options: `--json`,
`--output out/review.json`, `--analysis-only`, `--no-preflight`.

## Design decisions verified against docs and source

The official CrewAI docs (LLM and LLM Connections pages) were checked before
writing the model integration. Some behaviour differs from the docs, so the
pinned source (`crewai==1.15.41`) was treated as the authority:

* **Model string and endpoint.** The docs specify `LLM(model="ollama/<model>",
  base_url="http://localhost:11434")`, and that is what `OllamaProvider.create_llm` uses.
* **Why no LiteLLM.** The docs say non-native providers use LiteLLM
  (`crewai[litellm]`). In 1.15.41, however, `ollama/` resolves to CrewAI's native
  `OpenAICompatibleCompletion` (Ollama's `/v1` endpoint through the OpenAI SDK), so
  LiteLLM is never used. It is deliberately not installed, which removes a large
  dependency. `tests/unit/test_llm_factory.py` fails if a CrewAI upgrade changes
  this routing.
* **Structured outputs.** With `output_pydantic`, CrewAI calls
  `beta.chat.completions.parse(response_format=Model)`, which sends an OpenAI
  *strict* JSON schema. Ollama enforces it with grammar-constrained decoding.
  Output models therefore avoid `dict` fields and defaults
  (`tests/unit/test_contracts.py` enforces this).
* **Two schema constructs crash Ollama 0.16.2.** Both were verified in
  `journalctl -u ollama`: a regex `pattern`, and any `maxLength`/`maxItems` above
  2000 ("number of repetitions exceeds sane defaults"). In each case grammar
  compilation fails, and the runner then segfaults in `common_sampler_csample`
  instead of returning an error. Output models therefore use no `pattern` or
  `format` and keep every bound at 1500 or less. The contract tests check this for
  all seven agents' output models, and HTTP 5xx from Ollama maps to
  `LLMServerError` with a pointer to the server log.
* **Why provision a model.** Ollama's `/v1` endpoint ignores per-request
  `options.num_ctx` (verified on Ollama 0.16.2), so models run with the server
  default of 4096 tokens and longer prompts are silently truncated.
  `aisec-worker provision-model` creates a derived model with `num_ctx` baked in.
  It shares the base model's weights, so it takes no extra disk. `health` reports
  the effective context and degrades when it is too small. Alternative: set
  `OLLAMA_CONTEXT_LENGTH` on the Ollama server.
* **Telemetry off.** `OTEL_SDK_DISABLED`, `CREWAI_DISABLE_TELEMETRY`,
  `CREWAI_DISABLE_TRACKING` and `CREWAI_TRACING_ENABLED=false` are set in
  `aisec_worker/_bootstrap.py` before CrewAI is imported.
* **Error mapping.** CrewAI wraps provider failures (`ConnectionError` ←
  `openai.APIConnectionError`, `ValueError` ← `openai.NotFoundError`, a bare
  `Exception` when guardrail retries run out). `errors.classify_exception` walks
  the cause chain and returns `LLMConnectionError`, `LLMTimeoutError`,
  `ModelNotAvailableError`, `GuardrailRejectedError`, `StructuredOutputError` or
  `CrewExecutionError`, each with an actionable hint.
* **Event logging.** Handlers are attached with `on`/`off`, not
  `scoped_handlers()`, because the latter detaches CrewAI's own listeners too.
  They run on the bus thread pool, so state is lock-protected and `flush()` is
  called before detaching.
* **Template injection.** CrewAI interpolates `{placeholders}` with sequential
  `str.replace`, so target data containing `{method}` would be expanded. Our own
  placeholder names are defused inside untrusted values (`agents/untrusted.py`).
  For the same reason, prompt templates never contain a literal `{{CANARY_URL}}`:
  CrewAI's variable regex would read `{CANARY_URL}` inside it as a variable.
* **Guardrails see `pydantic=None` after tool use.** When the final answer is text
  (always the case after a tool loop), CrewAI passes the guardrail
  `TaskOutput.pydantic = None` and converts only afterwards. Our guardrails parse
  `raw` themselves and attach the validated model (`agents/structured.py`), so no
  extra LLM conversion call is made and a retry never repeats side-effecting tool
  calls just to fix formatting.
* **Tool results are cached by default.** CrewAI would replay a cached result for
  a repeated identical tool call, so a second `execute_next_batch("P1")` would not
  execute. Every tool sets `cache_function` to never cache, and agents and crews
  run with `cache=False` (enforced by the permission check).

## CLI exit codes

`0` success (or degraded health) · `1` unhealthy / unexpected · `2` configuration
error · `3` LLM unavailable · `4` crew, agent input, permission or structured-output failure.

## Tests

* `tests/unit/` (default, about 10 s, no Ollama):
  * **One file per agent** in `tests/unit/agents/` (`test_agent_<name>.py`). They drive
    the real CrewAI Agent/Task/Crew with `ScriptedLLM` (`tests/support/fake_llm.py`),
    which replays scripted answers and native tool calls. Covered: definition, happy
    path, guardrail feedback and retry, retry exhaustion, invalid input, and
    agent-specific security cases (injected auth flip, catalogue rejections never
    reaching the validator, mid-run revocation, tool budget, uncached tools,
    "confirmed" without evidence, count claims in reports).
  * `test_agent_permissions.py`: frozen profiles, capability escalation refused,
    tools not transferable, plus static source checks (no shell, no unaudited
    network clients, no `crewai_tools`, no invisible/bidi characters).
  * **One file per tool** in `tests/unit/tools/` (`test_tool_<name>.py`) plus
    `test_tool_common.py`: valid use, input validation, scope and authorization
    enforcement (revocation mid-run stops every tool), call budgets, logging, strict
    argument schemas without URL/host/path inputs, read-only ZAP access, and CrewAI
    integration through the scripted LLM.
  * Parser (hostile specs, alias bombs, external refs never fetched), catalogue,
    CVSS reference vectors, execution service (HMAC signing, typed errors,
    fallback), plus the infrastructure tests from the previous step.
* `tests/workflow/` (default, offline): the **complete workflow** through real CrewAI
  Flows and crews driven by a prompt-reading mock brain (`tests/support/mock_brain.py`)
  on the mock Library API: approval gate, refusals, retries, fallback, scan-id logging,
  persistence across processes, stage-graph conformance, parallel batches.
* `tests/security/` (default, offline, **must pass before lab execution**; `make
  security-selftest` runs it and writes the attestation the lab gate checks):
  unauthorized targets, SSRF, redirect bypasses, invalid methods and paths, prohibited
  payloads, rate limits, audit chain, credentials, the controlled executor, the lab
  gate, Docker network isolation and enforcement purity. See [docs/SECURITY.md](../../../docs/SECURITY.md).
* `tests/integration/` (`pytest -m integration`, needs Ollama and the configured
  model): infrastructure checks (availability, model, context window, inference,
  missing model, demo crew) and **one live test per agent** in
  `tests/integration/agents/` (the Executor's test exercises real tool calling
  against the simulated execution service).
