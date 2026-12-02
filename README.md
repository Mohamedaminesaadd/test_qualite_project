# AI-Assisted API Security Testing Platform

A multi-agent platform (CrewAI + local Ollama) for testing APIs in isolated,
authorized lab environments (OWASP Juice Shop, DVWA).

* Architecture and roadmap: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
* AI infrastructure (worker): [backend/services/worker/README.md](backend/services/worker/README.md)
* Security enforcement and lab execution: [docs/SECURITY.md](docs/SECURITY.md)
* Docker laboratory and OWASP ZAP: [docs/LAB.md](docs/LAB.md)
* REST API, database and scan worker: [docs/API.md](docs/API.md)

## Status

| Component | State |
|---|---|
| AI infrastructure: config, logging, LLM provider abstraction, health checks, crew runner | done |
| Two-agent demonstration (API Analyst → Security Analyst, Pydantic outputs) | done |
| Seven specialised agents with security profiles, guardrails and per-agent tests: [docs/AGENTS.md](docs/AGENTS.md) | done |
| Safe testing catalogue (`policies/`), safe OpenAPI parser, execution-service client contract | done |
| Six specialised read-only agent tools: [docs/TOOLS.md](docs/TOOLS.md) | done |
| Orchestrated seven-agent workflow with human approval gate (simulated execution): [docs/WORKFLOW.md](docs/WORKFLOW.md) | done |
| Deterministic security enforcement (scope/SSRF, request and payload policy, rate limits, audit, encrypted synthetic credentials), controlled HTTP executor, lab gate, Docker network isolation: [docs/SECURITY.md](docs/SECURITY.md) | done (lab execution off until enabled) |
| Docker laboratory: Juice Shop, DVWA, OWASP ZAP, PostgreSQL, FastAPI backend, localhost-only portal, isolated networks, ZAP client (health, passive scan, alerts, normalization, status; active scan off): [docs/LAB.md](docs/LAB.md) | done |
| REST API for the multi-agent workflow (FastAPI, SQLAlchemy/PostgreSQL, Alembic, background scan worker, status and agent tracking, RBAC, hash-chained audit): [docs/API.md](docs/API.md) | done |
| Gateway HTTP service (real lab execution), frontend | planned, see roadmap |

## Quick start

Requires Python 3.12 or 3.13 and a running [Ollama](https://ollama.com) with a local model.

```bash
make install
cp backend/services/worker/.env.example backend/services/worker/.env
make provision-model BASE=qwen2.5:14b    # then set OLLAMA_MODEL in the .env as printed
make health
make demo
make campaign-plan    # seven-agent workflow on the mock API, then approve/execute (docs/WORKFLOW.md)
make test
make security-selftest   # all security tests must pass before lab execution can be enabled
make lab-up && make zap-demo && make lab-verify   # Docker lab, ZAP demo, isolation proof
```
