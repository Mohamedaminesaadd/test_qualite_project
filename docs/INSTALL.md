# Installation Guide

This guide installs the whole platform on one Linux machine: the local LLM (Ollama), the
Python worker and backend, the React user interface, and the isolated Docker laboratory
(OWASP Juice Shop, DVWA, the Library lab, OWASP ZAP, PostgreSQL). Allow about 1 hour, most of
it downloads. A demonstration scenario follows in [DEMO.md](DEMO.md).

> **Lab only.** The platform tests deliberately vulnerable applications on isolated Docker
> networks. Never register a production or third-party system as a target.

## 1. Prerequisites

| Component | Version used and tested | Notes |
|---|---|---|
| Linux x86-64 | Ubuntu, kernel 7.0 | 16 GB RAM or more recommended for a 14B model |
| Docker Engine + Compose v2 | 29.9, Compose 5.7 | the network isolation relies on `gateway_mode_ipv4: isolated` (Docker ≥ 28) |
| Python | 3.12 or 3.13 | `python3 -m venv` available |
| Node.js + npm | Node 24, npm 11 | only to build the UI |
| Ollama | 0.16.2 | on the host, see §2 |
| Disk | ~15 GB free | images (~6 GB), model (~9 GB) |
| GNU make, curl, jq | any | jq is used in the examples |

A GPU is optional. On a CPU-only machine (or 4 GB VRAM), a 14B model needs several minutes
per agent step; a full planning phase takes tens of minutes. Smaller models are faster but
produce weaker plans.

## 2. Ollama and the model

```bash
curl -fsSL https://ollama.com/install.sh | sh        # or your distribution's package
ollama pull qwen2.5:14b
```

The containers reach Ollama on the host through the `llm` Docker network (gateway
`10.77.3.1`). So Ollama must listen on an address that network can reach:

```bash
sudo systemctl edit ollama      # add:  [Service]  Environment="OLLAMA_HOST=0.0.0.0"
sudo systemctl restart ollama
# Optional, recommended: only the lab network may reach it
sudo ufw allow from 10.77.3.0/24 to any port 11434 proto tcp && sudo ufw deny 11434/tcp
```

## 3. Python packages (worker and backend)

```bash
git clone <repository> ai-api-security-testing && cd ai-api-security-testing
make install                                   # creates backend/.venv, installs both packages + dev tools
cp backend/services/worker/.env.example backend/services/worker/.env
make provision-model BASE=qwen2.5:14b NUM_CTX=8192
```

`provision-model` creates a model with the context window baked in. The default name is
`aisec-qwen2.5:14b-ctx8k`; the command prints it. Set it in the worker's `.env`:

```bash
sed -i 's/^OLLAMA_MODEL=.*/OLLAMA_MODEL=aisec-qwen2.5:14b-ctx8k/' backend/services/worker/.env
make health          # Ollama reachable, model present, context window correct
make health-deep     # one real inference (slow on CPU)
```

If you use another model, also change `OLLAMA_MODEL` for the `api` and `worker` services in
`infra/compose.yml`.

## 4. Tests (required before any laboratory execution)

```bash
make test                # worker: unit + security tests (no Ollama needed)
make security-selftest   # the must-pass security suite; writes the attestation the lab gate requires
make test-api            # backend integration tests on a disposable PostgreSQL container
```

All of them must pass. The lab gate refuses to open if the attestation is missing, or stale
because the enforcement code or the security tests changed since it was written.

## 5. User interface

```bash
make frontend-install    # npm ci with pinned versions, install scripts disabled
make frontend            # type-check + build into frontend/dist (served by the backend)
```

## 6. The Docker laboratory

```bash
make lab-up      # creates infra/secrets/*, builds the UI, builds and starts every service, waits until healthy
make lab-ps      # one line per service, all "healthy"
make lab-verify  # proves on the running lab that nothing escapes it (isolation probes)
```

`infra/scripts/init-secrets.sh` (run by `lab-up`) creates these files in `infra/secrets/` (git-ignored, directory mode 700):
* `zap_api_key.txt`, `postgres_password.txt`;
* `api_token.txt`: the bootstrap **admin** token;
* `credential_vault_key.txt`: the Fernet key of the encrypted credential vault;
* `library_lab_users.json`: the Library lab's synthetic accounts.

Only `127.0.0.1` ports are published:

| URL | Service |
|---|---|
| http://127.0.0.1:8088 | **platform UI and REST API** (OpenAPI document at `/openapi.json`) |
| http://127.0.0.1:8090 | OWASP ZAP API (key required) |
| http://127.0.0.1:3100 / :4280 / :3200 | Juice Shop / DVWA / Library lab (manual exploration) |

## 7. Accounts and tokens

Each person gets their own token. A token is printed once; only its SHA-256 is stored.

```bash
make api-token USER=alice ROLE=analyst      # imports specifications, starts scans
make api-token USER=bob   ROLE=approver     # approves or rejects execution plans
make api-token USER=carol ROLE=viewer       # read-only
```

Open http://127.0.0.1:8088 and paste the token. The token stays in the browser tab's session
storage only. **A scan must be approved by a person other than its creator**, so the
demonstration needs two accounts: an analyst and an approver.

## 8. Laboratory execution (optional, reviewed configuration)

By default, approved scans of lab targets do **not** execute: the gate is closed
(`LAB-DISABLED`) and the worker has no network route to the lab. Real execution against the
Library lab uses a separately reviewed override, `infra/compose.lab-execution.yml`, which
changes only the worker:
* it attaches the worker to `zapnet` only. The targets are reachable solely **through the ZAP
  proxy**, after the deterministic ScopeValidator, request and payload policies, and rate limiter;
* it mounts the self-test attestation read-only;
* it gives the worker the vault key and the synthetic accounts.

```bash
make security-selftest                         # fresh attestation (must be current)
LAB_EXECUTION_ENABLED=true make lab-exec-up    # recreate the worker with the override, gate open
make lab-exec-accounts                         # import the Library lab's synthetic accounts (encrypted)
make lab-verify                                # isolation probes in the execution layout
# ... run and approve scans (DEMO.md) ...
make lab-exec-down                             # back to the default worker: no route to the lab
```

Active ZAP scanning stays disabled. It requires a reviewed, dated
`policies/zap-active-scan.yaml` (docs/LAB.md §5).

## 9. Final validation

```bash
make validate
```

It checks the following on the running system and saves every raw response and the exported
PDF under `out/validation/<UTC>/` (`summary.md`):
* the Ollama connection;
* real agent executions;
* database persistence across an API restart;
* enforcement: attestation, isolation probes, refusals (no token, invalid token, unregistered
  target, active scan while disabled);
* a ZAP passive run with an out-of-scope path that must be refused, and reproducibility
  against the previous run;
* comparison metrics;
* PDF/JSON report export;
* lab execution status.

`PENDING` means a human step is missing, for example an approval. The script never approves,
creates accounts or enables execution.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `/ready` shows `"ollama": null` | Ollama not listening on `0.0.0.0` (§2), or the firewall blocks `10.77.3.0/24` |
| Agents fail with timeouts | CPU inference is slower than `OLLAMA_REQUEST_TIMEOUT_S` (900 s in compose); use a smaller model or a GPU |
| Scan fails with `LAB-DISABLED` after approval | expected without §8 |
| `LAB-ATTESTATION-STALE` | code or security tests changed: `make security-selftest`, then `make lab-exec-up` again |
| `LAB-NO-GATEWAY` | the worker has no ZAP proxy configured: use `make lab-exec-up` (override) |
| UI shows 401 | token revoked or mistyped; issue a new one (§7) |
| `make lab-up` fails on `frontend/dist` | run `make frontend` first (the backend mounts the built UI read-only) |

Cleanup: `make lab-down` (containers and networks). Run `docker volume rm aisec_pgdata aisec_api-data`
(and `aisec_worker-data` if you used §8) only if you also want to delete the database, the
backend's data and the worker's audit log.
