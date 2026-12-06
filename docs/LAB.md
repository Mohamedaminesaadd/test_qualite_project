# The Controlled Laboratory: Juice Shop, DVWA, OWASP ZAP

| | |
|---|---|
| **Compose file** | `infra/compose.yml` (project name `aisec`) |
| **Localhost portal** | `infra/portal/nginx.conf` |
| **Scripts** | `infra/scripts/init-secrets.sh`, `infra/scripts/verify-lab-isolation.sh` |
| **Lab targets** | `policies/lab-targets.yaml` |
| **ZAP active scan (off)** | `policies/zap-active-scan.yaml` |
| **ZAP client** | `backend/services/worker/src/aisec_worker/zap/` (`client.py`, `lab.py`, `active.py`) |
| **Backend** | `backend/services/api/` (FastAPI) |
| **Tests** | `tests/security/test_docker_isolation.py`, `tests/security/test_zap_scope.py`, `backend/services/api/tests/` |

All commands below run from the repository root unless a `cd` is shown.

## 1. Architecture

```mermaid
flowchart LR
  subgraph host[Host]
    browser[Browser / CLI] -->|127.0.0.1 only| P
    ollama[(Ollama<br/>external, :11434)]
  end
  subgraph edge[edge 10.77.9.0/24<br/>bridge, no NAT]
    P[portal<br/>nginx TCP forwarder]
  end
  subgraph lab[lab 10.77.0.0/24<br/>internal + isolated]
    JS[juice-shop .10]
    DV[dvwa .11]
    CA[canary .53]
    Z[zap .20]
  end
  subgraph zapnet[zapnet 10.77.2.0/24<br/>internal + isolated]
    Z2[zap .20<br/>API + proxy]
  end
  subgraph core[core 10.77.1.0/24<br/>internal + isolated]
    PG[(postgres .5)]
    API[api .30<br/>FastAPI]
  end
  subgraph llm[llm 10.77.3.0/24<br/>internal]
    API2[api .30]
  end
  P -->|3100| JS
  P -->|4280| DV
  P -->|8090| Z2
  P -->|8088| API
  API -->|API key| Z2
  Z -.passive scan,<br/>proxy.-> JS
  API --> PG
  API2 -->|10.77.3.1| ollama
```

| Service | Image | Networks | Published | Storage | Health check |
|---|---|---|---|---|---|
| `juice-shop` | `bkimminich/juice-shop` (digest-pinned) | lab | via portal `127.0.0.1:3100` | none (ephemeral) | `/rest/admin/application-version` |
| `dvwa` | `vulnerables/web-dvwa` (digest-pinned) | lab | via portal `127.0.0.1:4280` | none (ephemeral) | `/login.php` |
| `library-lab` | `python:3.12-slim` (digest-pinned) + `infra/lab/library_api.py` | lab | via portal `127.0.0.1:3200` | none (ephemeral) | `/api/books` |
| `canary` | `python:3.12-slim` (digest-pinned) | lab | none | none | HTTP 200 |
| `zap` | `ghcr.io/zaproxy/zaproxy` 2.17.1 (digest-pinned) | lab, zapnet | via portal `127.0.0.1:8090` | none (ephemeral) | `core/view/version` with the API key |
| `postgres` | `postgres:16` (digest-pinned) | core | none | `pgdata` | `pg_isready` |
| `api` | `aisec-api:dev` (built, no CrewAI) | core, zapnet, llm | via portal `127.0.0.1:8088` | `api-data` (audit log) | `/health` |
| `worker` | `aisec-worker:dev` (built, CrewAI) | core, llm | none | none (state in PostgreSQL) | database reachable (`python -m aisec_api.healthcheck`) |
| `portal` | `nginx` 1.30.8 alpine (digest-pinned) | edge, lab, zapnet, core | `127.0.0.1:{3100,4280,8090,8088}` | none | `/healthz` (container-local) |
| Ollama | on the host (systemd) | n/a | host `:11434` | host | `GET /ready` of the backend |

### Why each isolation measure is there

- **Every network except `edge` is `internal: true`.** Docker installs no route out, so there is no internet and no LAN access.
- **`lab`, `core` and `zapnet` also use `gateway_mode_ipv4: isolated`.** On this Docker version (29.9) an internal network still lets containers connect to the **host** through the bridge address. A probe container reached your Ollama, which listens on `0.0.0.0:11434`. With isolated mode the bridge has no host address, so that path is closed. External DNS names also do not resolve on these networks.
- **`llm` is the one internal network with a host gateway** (`10.77.3.1`), because Ollama runs on the host as an external local service. Only the backend is attached to it. Note that the backend can therefore reach anything your host serves on `0.0.0.0`, not only Ollama.
- **Vulnerable services are bound to localhost through the portal.** Docker cannot publish ports from an internal network: the port is open on the host but unreachable (verified). The portal is an nginx TCP forwarder with a fixed configuration.
  - It sits on `edge` with NAT disabled, so it has no way out either.
  - It listens only on its edge address, so lab containers cannot use it as a stepping stone.
  - Docker publishes it on `127.0.0.1` only, so it is not reachable from your LAN.
- **ZAP is confined.**
  - It listens on its `zapnet` address only, so lab applications can neither use it as a proxy nor reach its API.
  - Every API call needs the key from a Docker secret, and calls are accepted only from `zapnet` addresses.
  - It runs with `-silent`, so it makes no update checks.
  - It starts in *safe* mode (`-config view.mode=safe`): no spidering, active scanning or fuzzing, even before the controller connects. The controller re-enforces safe mode before every use.
- **The backend listens on its `core` address only.** ZAP parses hostile content from the lab, so ZAP cannot connect to the backend.
- **The scan worker runs the CrewAI agents on `core` and `llm` only.** It reaches PostgreSQL and the host's Ollama, never a lab target or ZAP. The API applies the Alembic migrations when it starts (docs/API.md).
- **Every service is hardened:**
  - `no-new-privileges` and all capabilities dropped; DVWA and PostgreSQL get back only the few they need to start;
  - memory and PID limits;
  - read-only root filesystems where the software allows it;
  - `restart: "no"`, so a vulnerable lab never comes up on its own after a reboot.

## 2. One-time setup

```bash
# Secrets (ZAP API key, backend bearer token, PostgreSQL password, Library lab synthetic accounts)
# in infra/secrets/ (git-ignored)
infra/scripts/init-secrets.sh

# Pull the images and build the backend image
docker compose -f infra/compose.yml pull --ignore-buildable
docker compose -f infra/compose.yml build api worker

# Validate the file (does not start anything)
docker compose -f infra/compose.yml config --quiet && echo valid
```

Ollama must listen on an address the `llm` network can reach. Yours runs with `OLLAMA_HOST=0.0.0.0` (systemd), which works but also exposes it to your LAN. You can restrict that with a host firewall rule:

```bash
sudo ufw allow from 10.77.3.0/24 to any port 11434 proto tcp
sudo ufw deny 11434/tcp
```

## 3. Day-to-day Docker commands

```bash
docker compose -f infra/compose.yml up -d                 # start the lab (waits for nothing)
docker compose -f infra/compose.yml up -d --wait          # start and wait until all are healthy
docker compose -f infra/compose.yml ps                    # state and health of every service
docker compose -f infra/compose.yml logs -f zap api worker   # follow logs
docker compose -f infra/compose.yml exec api aisec-api-admin issue-token --user alice --role analyst
docker compose -f infra/compose.yml exec api alembic -c /app/alembic.ini current   # schema version
docker compose -f infra/compose.yml logs --since 10m canary   # SSRF callbacks received
docker compose -f infra/compose.yml restart juice-shop    # reset Juice Shop (in-memory state)
docker compose -f infra/compose.yml up -d --force-recreate dvwa zap   # clean DVWA and ZAP
docker compose -f infra/compose.yml stop                  # stop everything, keep data
docker compose -f infra/compose.yml down                  # remove containers and networks, keep volumes
docker compose -f infra/compose.yml down -v               # ... and delete pgdata/api-data
docker compose -f infra/compose.yml build --no-cache api  # rebuild the backend image
docker compose -f infra/compose.yml exec postgres psql -U aisec -d aisec -c '\dt'   # inspect the DB

# Health, one line per service
docker inspect --format '{{.Name}} {{.State.Health.Status}}' $(docker compose -f infra/compose.yml ps -q)

# Networks and their isolation options
docker network inspect aisec_lab --format '{{.Name}} internal={{.Internal}} {{json .Options}}'
docker network ls --filter name=aisec_

# Resource usage
docker stats --no-stream $(docker compose -f infra/compose.yml ps -q)
```

Entry points on the host (all `127.0.0.1`):

| URL | What |
|---|---|
| <http://127.0.0.1:3100> | Juice Shop |
| <http://127.0.0.1:4280> | DVWA (first visit: `/setup.php` → *Create / Reset Database*, then log in as `admin` / `password`) |
| <http://127.0.0.1:3200/api/books> | Library lab (deliberately vulnerable API with a documented set of weaknesses; synthetic accounts in `infra/secrets/library_lab_users.json`) |
| `http://127.0.0.1:8090` | ZAP API (header `X-ZAP-API-Key`) and ZAP proxy |
| `http://127.0.0.1:8088` | Platform UI (sign in with a token) and REST API (`Authorization: Bearer $(cat infra/secrets/api_token.txt)`) |

## 4. OWASP ZAP integration

The ZAP client (`aisec_worker/zap/`) has three layers:

- **`ZapClient`** is the only path to the ZAP API.
  - It sends the key in the `X-ZAP-API-Key` header, never in a URL.
  - It calls only allowlisted operations: no scripts, no add-on installation, no `accessUrl`, no spider and no upstream-proxy settings.
  - It requires a local or private API address.
- **`ZapLabController`** applies the lab policy.
  - It enforces *safe* mode.
  - It creates one context per **registered** target (`aisec-<target_id>`) from `policies/lab-targets.yaml`, takes every other context out of scope, and turns on `scanOnlyInScope` for passive scanning.
  - It sends passive-scan traffic as read-only GETs **through ZAP's proxy**. Each URL first passes the deterministic scope, path and query rules, is rate limited, and is audited.
- **`ActiveScanGuard`** keeps active scanning disabled by default (§5).

| Capability | CLI (`cd backend/services/worker`) | Backend endpoint |
|---|---|---|
| Health check | `aisec-worker zap health` | `GET /zap/health`, `GET /ready` |
| Passive scan | `aisec-worker zap passive-scan --target juice-shop --path / --path /rest/languages` | `POST /zap/targets/{id}/passive-scan` `{"paths": [...]}` (persisted) |
| Alert retrieval + normalization | `aisec-worker zap alerts --target juice-shop [--json]` | `GET /zap/targets/{id}/alerts` |
| Scan status | `aisec-worker zap status --target juice-shop` | `GET /zap/targets/{id}/status` |
| Past runs | n/a | `GET /zap/targets/{id}/runs` (from PostgreSQL) |
| Active scan | `aisec-worker zap active-scan --target … --approver …` (refused) | `POST /zap/targets/{id}/active-scan` (403 by default) |

Normalization (`zap/normalize.py`) keeps only alerts on the target's own hosts. It removes hosts, URLs and attack strings, redacts the evidence, and de-duplicates by plugin, path, method and parameter.

Host-side CLI settings (the portal publishes ZAP on localhost):

```bash
cd backend/services/worker
export ZAP_API_URL=http://127.0.0.1:8090
export ZAP_API_KEY_FILE=../../../infra/secrets/zap_api_key.txt
```

## 5. Active scanning (disabled by default)

Active scanning needs a **separately reviewed laboratory configuration**. `ActiveScanGuard` refuses it unless all of the following hold, each with its own rule id:

1. `policies/zap-active-scan.yaml` has `enabled: true` (`ZAP-ASCAN-DISABLED`).
2. Its exact content is pinned: `ZAP_ACTIVE_SCAN_CONFIG_SHA256=$(sha256sum policies/zap-active-scan.yaml | cut -d' ' -f1)`. Any later edit is refused (`ZAP-ASCAN-NOT-PINNED`, `ZAP-ASCAN-CONFIG-CHANGED`).
3. It names a human `reviewed_by` and a `reviewed_on` date (`ZAP-ASCAN-NOT-REVIEWED`).
4. It is not expired, and `expires_on` is at most 30 days after the review (`ZAP-ASCAN-EXPIRED`).
5. The target is listed and registered (`ZAP-ASCAN-TARGET-NOT-APPROVED`).
6. A named human starts the scan (`ZAP-ASCAN-APPROVER`).
7. The lab execution gate is open: the security self-test passed and `LAB_EXECUTION_ENABLED=true` (`LAB-*`).

The policy is bounded: attack strength LOW or MEDIUM, at most 2 threads per host, at least 100 ms between requests, and hard per-rule and per-scan time limits. During the scan ZAP runs in *protected* mode, so it attacks only in-scope URLs; afterwards it returns to *safe* mode. In safe mode ZAP itself also refuses active scans, which the verification script checks.

## 6. Demonstration (Juice Shop)

```bash
infra/scripts/init-secrets.sh
docker compose -f infra/compose.yml up -d --build --wait
cd backend/services/worker
export ZAP_API_URL=http://127.0.0.1:8090 ZAP_API_KEY_FILE=../../../infra/secrets/zap_api_key.txt
aisec-worker zap demo --target juice-shop
```

The demo runs these steps in order:

1. Checks ZAP's health.
2. Enforces safe mode.
3. Creates the `aisec-juice-shop` context and prints its include and exclude regexes.
4. Passively scans 7 read-only Juice Shop pages through ZAP. In the same run it submits 8 inputs that must be refused before anything reaches ZAP: another lab target, cloud metadata, the internet, an unregistered port, a scheme change, a raw IP, an excluded path and an encoded traversal.
5. Waits for ZAP's passive queue to drain, then prints the normalized alerts.
6. Prints the scan status.
7. Shows that the active scan is refused.

The report is written to `out/zap-demo/<scan-id>.json`.

The same flow through the backend:

```bash
TOKEN=$(cat infra/secrets/api_token.txt)
curl -s http://127.0.0.1:8088/ready
curl -s -H "Authorization: Bearer $TOKEN" -X POST http://127.0.0.1:8088/api/v1/zap/targets/juice-shop/passive-scan \
     -H 'Content-Type: application/json' -d '{"paths": ["/", "/rest/languages", "http://169.254.169.254/"]}'
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8088/api/v1/zap/targets/juice-shop/alerts
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8088/api/v1/zap/targets/juice-shop/runs
```

## 6b. Laboratory execution (reviewed override)

`infra/compose.lab-execution.yml` is the separately reviewed configuration that lets approved
scans execute against the Library lab. It changes **only the worker**:
* network: `zapnet` only (`10.77.2.40`). The worker can reach nothing in the lab except ZAP's
  proxy (`ZAP_PROXY_URL=http://10.77.2.20:8080`), and ZAP only forwards in-scope URLs;
* `LAB_EXECUTION_ENABLED` from the environment, default `false`;
* the self-test attestation, bind-mounted read-only from
  `backend/services/worker/out/security/` (the stack refuses to start if the file is missing);
* secrets: `credential_vault_key` (Fernet, created by `init-secrets.sh`) and
  `library_lab_users`;
* volume `worker-data` for the audit log and the encrypted vault.

```bash
make security-selftest
LAB_EXECUTION_ENABLED=true make lab-exec-up      # recreates the worker with the override
make lab-exec-accounts                           # synthetic accounts -> encrypted vault
make lab-verify                                  # isolation probes in this layout (table in §7)
make lab-exec-down                               # default worker again (no route to the lab)
```

`tests/security/test_docker_isolation.py` checks that the override changes nothing but the
worker and is valid compose.

## 7. Verifying that nothing escapes the lab

```bash
infra/scripts/verify-lab-isolation.sh      # exit code 0 = every check passed
```

For every service, the script runs a throwaway `alpine` container **inside that service's own network namespace** (`docker run --network container:<id>`). This works even for distroless images such as Juice Shop. From there it checks:

| From | Must be blocked | Must work (positive controls) |
|---|---|---|
| juice-shop, dvwa, canary | internet by IP and by name, external DNS, the host through any gateway (Ollama), the host's LAN address, PostgreSQL, the backend, ZAP (lab and control addresses), the portal's lab-side address | lab peers |
| zap | internet, DNS, host, LAN, PostgreSQL, backend | `juice-shop.lab:3000` |
| api | internet, DNS, LAN, lab targets directly | host Ollama, PostgreSQL, ZAP API |
| worker (CrewAI) | internet, DNS, LAN, lab targets, ZAP | host Ollama, PostgreSQL |
| worker with the lab-execution override | lab targets directly, the backend on `zapnet`; through the proxy: `example.com`, host Ollama | ZAP proxy; through the proxy: `library.lab:8080/api/books` |
| postgres, portal | internet; PostgreSQL also cannot reach the lab | the portal's forwarding targets |
| host | published ports on anything but `127.0.0.1`, access through the LAN address | `127.0.0.1:3100` |
| ZAP proxy | `example.com`, `1.1.1.1`, metadata, host Ollama (LAN and gateway), PostgreSQL, backend, docker0 | `juice-shop.lab:3000` |
| ZAP API | calls without the key; an active scan in safe mode | the mode is `safe` |

The static counterpart, `tests/security/test_docker_isolation.py`, is part of the must-pass security suite (`make security-selftest`). It fails if the compose file drifts from these rules, for example if a vulnerable app joins another network, a port binds to `0.0.0.0`, a network loses `internal` or isolated mode, or ZAP listens on the lab side.

## 8. Cleanup

```bash
docker compose -f infra/compose.yml down -v --remove-orphans   # containers, networks, volumes
docker image rm aisec-api:dev aisec-worker:dev                 # the built backend images
rm -rf infra/secrets                                           # secrets (re-create with init-secrets.sh)
```
