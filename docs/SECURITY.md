# Deterministic Security Enforcement and Controlled Execution

| | |
|---|---|
| **Code** | `backend/services/worker/src/aisec_worker/enforcement/` (plain Python), `execution/lab.py` (workflow adapter) |
| **Registered lab targets** | `policies/lab-targets.yaml` |
| **Network isolation** | `infra/compose.yml` |
| **Must-pass tests** | `backend/services/worker/tests/security/` (511 tests) |
| **Lab gate** | `aisec-worker security selftest`, then `LAB_EXECUTION_ENABLED=true` |

The enforcement layer protects the platform from being used for unauthorized security testing. **It is ordinary deterministic Python.** It imports no LLM library and no agent, crew or workflow code, and a test checks this transitively. No agent tool can reach it. Nothing an LLM produces can change its rules: an LLM's output can only be *refused* by these components, never trusted by them.

## 1. Components

| Component | Module | Decides |
|---|---|---|
| `TargetRegistry` / `RegisteredTarget` | `targets.py` | Which lab targets exist. Each entry is validated at registration: environment `lab`; private lab networks no broader than /16; no overlap with protected or platform networks; base URL, hosts and ports consistent; TRACE/CONNECT impossible; DELETE only if enabled explicitly. |
| `ScopeValidator` | `scope.py` | Whether this exact URL is an approved lab destination right now (see §3). Returns the **pinned** IP address the socket must use. |
| `RequestPolicy` + `ApiSurface` | `request_policy.py` | Whether the request is a registered API operation with an allowed method and a safe path, headers, query and body (see §4). |
| `PayloadPolicy` | `payload_policy.py` | Whether every mutation value is an allowlisted, non-destructive template (see §5). Resolves placeholders by code. |
| `RateLimiter` | `rate_limit.py` | Token bucket per target (requests/s and burst), concurrency per target, and a hard request budget per campaign. |
| `AuditLogger` | `audit.py` | Append-only, hash-chained JSON Lines record of every decision. Details are redacted. `verify()` detects edited, deleted or reordered records. |
| `CampaignAuthorization` | `approval.py` | The human approval as the executor sees it: scan, target, expiry, a named human approver, and the content hash of every approved test. |
| `CredentialVault` | `credentials.py` | Synthetic accounts only. Fernet-encrypted at rest and in memory, decrypted at send time, scrubbed from evidence. |
| `sanitize` | `sanitize.py` | What of a response may be kept: allowlisted headers, `Set-Cookie` without values, redacted and truncated bodies. |
| `LabExecutionGate` | `attestation.py`, `selftest.py` | Whether real network execution is allowed at all (see §7). |
| `ControlledHttpExecutor` | `executor.py` | The **only** code that sends a request to a lab target. It runs every check before every request. |

## 2. One request, step by step

```mermaid
flowchart LR
  A[approved test] --> G{Lab gate}
  G --> H{Human approval<br/>content hash}
  H --> P{PayloadPolicy}
  P --> B[build request<br/>by code]
  B --> R{RequestPolicy}
  R --> S{ScopeValidator<br/>DNS pinned}
  S --> L{RateLimiter}
  L --> C[attach synthetic<br/>credentials]
  C --> X[send: no redirects,<br/>timeouts, size cap]
  X --> E[sanitise evidence]
  G & H & P & R & S & L -. refused .-> D[audit: denied<br/>nothing sent]
  X --> AU[audit: sent / received / redirect]
```

Any refusal stops that request, is written to the audit log with its rule id, and is reported to the workflow as `blocked_by_policy`. The executor never raises past the workflow: one refused test does not stop the rest.

What is sent:

- `follow_redirects=False`.
- `trust_env=False`, so proxy variables cannot reroute traffic.
- Connect, read, write and pool timeouts, plus an overall deadline.
- `Accept-Encoding: identity`, so a compressed response cannot expand into a decompression bomb.
- A streamed response-size cap: a response whose declared size is too large is not read at all.
- The socket connects to the pinned IP. The registered host name goes in `Host` and the TLS SNI.
- A `User-Agent: aisec-lab-executor/1.0` and an `X-AISec-Scan` header, so lab logs show which campaign sent each request.

## 3. Scope validation and SSRF protection

| Check | Rule id |
|---|---|
| Target registered | `SCOPE-TARGET-NOT-REGISTERED` |
| Well-formed URL: ASCII only (no IDN or homoglyphs), no whitespace, control characters, backslashes or fragments, no percent-encoding in the host | `SCOPE-URL-INVALID` |
| Scheme http/https, and the registered one | `SCOPE-SCHEME-DENIED` |
| No user-info (`http://lab@evil/`) | `SCOPE-USERINFO` |
| Host exactly one of the registered names. IP literals in any spelling (decimal, hex, octal, short, IPv6, mapped) never match. | `SCOPE-HOST-NOT-ALLOWED` |
| Port registered | `SCOPE-PORT-NOT-ALLOWED` |
| **Every** resolved address outside protected networks: loopback, `0.0.0.0/8`, link-local including `169.254.169.254` and `fd00:ec2::254` metadata, multicast, reserved, CGNAT, IPv4-mapped IPv6 | `SCOPE-SSRF-DENIED-ADDRESS` |
| Every resolved address inside the target's lab networks | `SCOPE-OUTSIDE-LAB-NETWORK` |
| DNS pinning: a host may not later resolve to addresses outside its first validated set | `SCOPE-DNS-REBINDING` |

**Redirects are never followed.** The `Location` of a 3xx response is validated with the same `ScopeValidator`. An out-of-scope target, or one that resolves to a protected address, is audited as `redirect.rejected` / `REDIRECT-OUT-OF-SCOPE`. A change of host, port or scheme is audited as `REDIRECT-HOST-CHANGE`. In both cases the evidence shows a marker instead of the location. A same-origin redirect is recorded as `REDIRECT-NOT-FOLLOWED`.

## 4. Request policy

- **Methods.** `TRACE`, `TRACK`, `CONNECT`, `DEBUG`, WebDAV verbs and unknown or lowercase methods are always denied (`REQ-METHOD-DENIED`). Otherwise the method must be in the target's `allowed_methods` (`REQ-METHOD-NOT-ALLOWED`).
- **Operations.** `(method, path template)` must be in the target's `ApiSurface`, which is built from the **deterministically parsed** OpenAPI document (`REQ-OPERATION-UNKNOWN`). A hallucinated endpoint in an agent's inventory cannot be requested.
- **Paths.** The path must match its template, stay inside `path_prefixes` (matched on segment boundaries), and stay outside `excluded_paths` (case-insensitive). The following are refused:
  - dot segments, `//` and backslashes
  - `;` matrix parameters
  - encoded `/`, `\`, `.`, NUL, `?` and `#`
  - double encoding
  - control and non-ASCII characters
  - paths that do not normalise to themselves

  Path parameter values are fully percent-encoded, so a value cannot add segments.
- **Headers.**
  - Names must be RFC 7230 tokens; values may not contain CR, LF or NUL (`REQ-HEADER-INJECTION`).
  - Routing and smuggling headers are forbidden (`REQ-HEADER-FORBIDDEN`): `Host`, `X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `Transfer-Encoding`, `Content-Length`, `X-HTTP-Method-Override`, `X-Original-URL` and others.
- **Query and body.** Counts and sizes are bounded. A body is allowed only on POST, PUT and PATCH, and only as JSON or form encoding.

## 5. Payload policy

A mutation value may come from only three sources:

1. a `payload_ref`: a template from the reviewed catalogue (`policies/safe-testing-catalogue.yaml`) that belongs to the test's technique;
2. placeholders only: `{{MARKER}}`, `{{CANARY_URL}}` or `{{OBJECT_ID_OF:<profile>}}`, resolved here by code from the registry and the vault;
3. a plain identifier (`[A-Za-z0-9_\-.:@]`, at most 128 characters, no `..`), for example `42`.

**Anything else is an arbitrary payload written by an LLM and is rejected** (`PAY-LLM-FREEFORM`).

Every value, including catalogue templates, is also checked against built-in rule families. Editing the catalogue cannot switch these off; a test adds every prohibited payload to a copy of the catalogue and checks it is still refused.

| Family | Examples refused |
|---|---|
| Destructive | `DROP`/`TRUNCATE`/`ALTER`, `DELETE FROM`, `UPDATE … SET`, `INSERT INTO`, Mongo `.drop()`, `FLUSHALL`, `rm -rf`, fork bombs, `SHUTDOWN` |
| Data extraction | `UNION SELECT`, `SELECT … FROM`, `information_schema`/`sqlite_master`/`pg_catalog`, `LOAD_FILE`, `INTO OUTFILE`, `/etc/passwd`, `/proc/self/environ`, `.env`, `.ssh/`, `win.ini`; traversal to anything but the allowlisted `etc/hostname`; `$regex` |
| Persistence | `CREATE TRIGGER/PROCEDURE/USER`, `GRANT`, crontab, `authorized_keys`, `.bashrc`, Redis `CONFIG SET dir`, PHP/JSP web shells |
| Command execution | `; cmd`, `\| cmd`, `&& cmd`, `$(…)`, backticks, `${IFS}`, `system(`/`exec(`/`eval(`, `child_process`, `__import__`, `xp_cmdshell`, `COPY … TO PROGRAM`, reverse shells |
| Other code execution | XXE (`<!ENTITY`), deserialisation (`rO0AB`, PHP `O:8:`, `!!python/`, `$type`), SSTI and expression evaluation (`{{7*7}}`, `${…}`, `#{…}`, `__class__`), `$where` |
| Unbounded time | sleeps or delays above 5 s, `BENCHMARK(`, huge `randomblob` |
| Network | any URL, IP literal, `localhost`, metadata host, UNC path or `file:`/`gopher:`/`dict:` scheme other than the resolved `{{CANARY_URL}}` |

**Rejections are logged twice.** The `SecurityPolicy` runs `PayloadPolicy.screen` on every proposed test during planning, so a test with a rejected payload never reaches the human approval request. The executor runs `PayloadPolicy.resolve` again before each request. Every rejection is written as a `payload.rejected` audit record (or as a structlog warning when no audit log is attached), with the scan, test, technique, rule ids and reasons.

## 6. Execution limits, evidence and credentials

- **Rates.** Per target (`policies/lab-targets.yaml`):
  - `requests_per_second` and `burst`: a caller is paced, and a wait longer than 5 s is refused with `RATE-LIMIT-EXCEEDED`;
  - `max_concurrency` (`RATE-CONCURRENCY-EXCEEDED`);
  - `max_requests_per_campaign` (`RATE-BUDGET-EXHAUSTED`), which time does not refill.
- **Sizes and times.** Per target: `connect_timeout_s`, `read_timeout_s`, `max_response_bytes` and `max_request_body_bytes`.
- **Evidence.**
  - Only allowlisted response headers are kept, and `Set-Cookie` is reduced to the cookie name and its flags.
  - Bodies are decoded leniently, control characters are stripped, and the result is truncated to 4 000 characters.
  - Tokens, hashes and keys are redacted, and the vault's own credentials are scrubbed even if the target echoes them back.
- **Synthetic data.** Accounts must be synthetic identities: `aisec-*`, or an address on a reserved test domain (`.lab`, `.test`, `.example`, `.invalid`, `example.com`). Baseline requests use the profile's own synthetic object id and fixed neutral values.
- **Credentials are never stored in plaintext.**
  - Secrets are encrypted the moment they are added, and decrypted only when a request is sent.
  - `vault.json` contains only ciphertext, is written with mode 0600, and its key (`CREDENTIAL_VAULT_KEY` or `CREDENTIAL_VAULT_KEY_FILE`) is kept elsewhere.
  - Nothing is logged.

```bash
aisec-worker security vault-key                 # generate a key; store it as a secret
aisec-worker security add-account --profile user_a --username aisec-user-a --object-id 1
```

## 7. Human approval and the lab execution gate

**Human approval before each campaign.** The workflow's approval gate (docs/WORKFLOW.md §3) is unchanged. In addition, before a lab service is created, `execution/lab.py` re-derives the approval from the campaign store independently of the workflow:

- the decision is `approved`;
- the decision is bound to the stored request and to the plan hash, recomputed now;
- it has not expired;
- the requested counts match the approved plan.

It then builds a `CampaignAuthorization` holding the content hash of every approved test. The executor checks it before **every** request:

- `APPROVAL-TEST-NOT-APPROVED`: a test edited after approval, or never approved;
- `APPROVAL-EXPIRED`;
- `APPROVAL-SCAN-MISMATCH` and `APPROVAL-TARGET-MISMATCH`;
- approvers that are agent or machine identities are refused.

**All tests must pass before laboratory execution is enabled.** `ControlledHttpExecutor` refuses to open real connections unless **both** of these hold:

1. `LAB_EXECUTION_ENABLED=true`. The default is `false`.
2. `aisec-worker security selftest` has written an attestation that meets all of these conditions:
   - it records **0 failures and 0 errors**;
   - it covers every required test module;
   - its SHA-256 fingerprint matches the current enforcement code and security tests;
   - its catalogue hash matches the current catalogue.

   Changing any enforcement module, security test or the catalogue closes the gate until the suite is run again.

The gate is checked when the executor is created and again for every request, so switching the flag off stops a running campaign. Only `httpx.MockTransport` (no network at all) is accepted without the gate; tests use it.

```bash
make test-security          # the suite alone
make security-selftest      # the suite + attestation  ->  out/security/selftest-attestation.json
make security-status        # gate, registered targets, audit chain
LAB_EXECUTION_ENABLED=true aisec-worker security status   # gate: open
```

### Lab execution path (reviewed override)

In the deployed platform, the scan worker builds the executor only **after** approval
(`aisec_worker.execution.lab_builder.build_lab_runtime`), in this order:
1. gate check;
2. a ZAP proxy is configured (otherwise `LAB-NO-GATEWAY`);
3. the target is in `policies/lab-targets.yaml`;
4. the audit logger (fsync) is created;
5. ScopeValidator, request policy built from the imported OpenAPI surface, PayloadPolicy,
   rate limiter, encrypted vault and gate are assembled.

The executor sends every request to the **ZAP proxy** (`upstream_proxy`), never directly. The
worker joins the lab only through the override `infra/compose.lab-execution.yml`, which changes
nothing but the worker:
* network `zapnet` only (no `lab` network);
* the attestation mounted read-only;
* the vault key and the synthetic accounts as Docker secrets;
* `LAB_EXECUTION_ENABLED` defaulting to `false`.

`make lab-verify` then proves from inside the worker:
* the ZAP proxy is reachable;
* the lab targets are **not** reachable directly;
* through the proxy only `library.lab:8080/api` answers;
* `example.com` and the host's Ollama are refused through the proxy.

Synthetic accounts are imported encrypted (`aisec-worker security import-accounts`), so the
vault file on disk holds ciphertext only.

`backend/services/api/tests/test_lab_execution.py` runs this path end to end against a
mock-transport Library lab. It checks proxy mode, the scope host, the audit `request.sent`
records via the proxy and the absence of tokens in the audit log. It also checks the
`LAB-NO-GATEWAY`, `LAB-DISABLED` and stale-attestation refusals, with nothing sent.

## 8. Docker-level egress restriction

The laboratory (`infra/compose.yml`, operated as described in [LAB.md](LAB.md)) adds a network boundary that holds even if application code were wrong:

- **Vulnerable apps and ZAP sit on isolated internal networks.** `lab`, `core` and `zapnet` are `internal: true` **and** use `gateway_mode_ipv4: isolated`. Containers on them reach neither the internet, nor the LAN, nor the host, and external DNS names do not resolve. On Docker 29 a plain internal network still reaches host services through its gateway, so the isolated mode is required.
- **Juice Shop, DVWA and the canary are attached to `lab` only.**
- **ZAP is attached to `lab` and `zapnet`.** It listens on its `zapnet` address only, and its API requires the key and a `zapnet` client address.
- **The backend is attached to `core`, `zapnet` and `llm`, never to `lab`.**
  - It reaches the lab only through ZAP's proxy, and only after the scope rules.
  - `llm` is internal, with the host gateway as its only exit, which is how the backend reaches the host's Ollama.
  - The backend listens on its `core` address only, so ZAP cannot reach it.
- **Ports are bound to `127.0.0.1` only, through the portal.** The portal is an nginx TCP forwarder on `edge` (NAT disabled) that listens on its edge address only.
- **No escape hatches.** No service uses host networking, privileged mode or a mounted Docker socket.
- **Every service is hardened.** All capabilities are dropped (a minimal set is added back for DVWA and PostgreSQL), with `no-new-privileges`, memory and PID limits, health checks and `restart: "no"`.
- **Registered targets must sit inside the lab network.** The targets in `policies/lab-targets.yaml` lie inside the `lab` subnet with their static addresses pinned (`host_addresses`), and every platform subnet is listed as `denied_networks`.

`tests/security/test_docker_isolation.py` checks these rules statically and validates the file with `docker compose config`. `infra/scripts/verify-lab-isolation.sh` proves them on the **running** lab from inside each service's network namespace.

## 9. Tests (`tests/security/`, all must pass)

| Module | Covers |
|---|---|
| `test_unauthorized_targets.py` | Unregistered target ids, hosts, ports, schemes; unsafe registrations (public, broad, loopback or metadata networks, non-lab environment); platform-network overlap; the real `lab-targets.yaml`; the executor refusing an unregistered target |
| `test_ssrf.py` | Allowlisted names resolving to loopback, metadata, CGNAT, multicast, public or other-lab addresses; IP literal spellings; URL-parser confusion (user-info, fragments, backslashes, encoded hosts, homoglyphs, CRLF); DNS rebinding; pinned-IP connection; SSRF payloads; the canary as the only URL |
| `test_redirects.py` | 12 escape locations × 5 redirect codes, never followed; same-origin redirects recorded; redirect plus rebinding; the client cannot follow |
| `test_request_policy.py` | Denied and unregistered methods; 26 invalid path forms; prefix boundaries; exclusions; path values that try to add segments; forbidden headers; header injection; query and body limits |
| `test_payload_policy.py` | Every catalogue template passes; 63 prohibited payloads across all families are refused, including when smuggled into the catalogue; LLM free-form payloads; placeholder resolution; audit and log of rejections |
| `test_rate_limit.py` | Burst, pacing, refill, maximum wait, campaign budget, concurrency, thread safety, executor budget and pacing |
| `test_audit_and_credentials.py` | Hash chain (edit, delete, reorder, restart); redaction; synthetic-only accounts; no plaintext on disk; wrong or missing key; credentials absent from evidence and audit |
| `test_controlled_executor.py` | Exact request built by code; per-request approval (unapproved, edited, expired, wrong endpoint, agent approver); streamed size cap; timeouts; transport failures; the lab gate (7 closed states, open, re-checked per request) |
| `test_docker_isolation.py` | §8 |
| `test_zap_scope.py` | ZAP API key and operation allowlist; local-only API; mode changes; contexts built only from registered targets (regexes checked); foreign contexts out of scope; tampered contexts rebuilt; passive scans send only validated URLs through ZAP; alerts limited to the target; active scan refused unless every condition in LAB.md §5 holds, bounded and in protected mode when it does |
| `test_enforcement_purity.py` | No LLM library and no agent, workflow or execution imports, even transitively; no agent can import enforcement; no enforcement class is a tool; only the executor opens connections; safe defaults |

`tests/workflow/test_lab_execution.py` runs the **complete seven-agent workflow** through `LabRuntime` and the `ControlledHttpExecutor` against a mock-transport lab. Every request reaches the pinned lab address under the registered host name and is matched by an audit record, and the evidence is scrubbed. Its other tests check that the runtime refuses changed counts and rejected or expired campaigns.

## 10. Not yet done

- **Gateway HTTP front end.** The HMAC-signed `GatewayExecutionClient` (docs/ARCHITECTURE.md §8.4) remains an alternative deployment. The platform now executes in the worker through the ZAP proxy instead (§7, *Lab execution path*). This keeps a single, audited egress point inside the lab.
- **Live executor run.** The full path is wired and tested against a mock transport. A real run against the Library lab needs, in this order:
  1. a current attestation;
  2. `LAB_EXECUTION_ENABLED=true make lab-exec-up`;
  3. **a human approver's decision**.

  Tools and agents never approve. Juice Shop and DVWA stay ZAP-passive-only until their own accounts and catalogue entries are reviewed.
