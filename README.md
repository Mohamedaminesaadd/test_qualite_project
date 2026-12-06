# AI-Assisted API Security Testing Platform

A multi-agent platform (CrewAI + local Ollama) for testing APIs in isolated, authorized lab
environments (OWASP Juice Shop, DVWA, a purpose-built Library lab). Seven specialised agents
plan the tests. Deterministic code enforces scope and payload policy. A human approves before
anything executes, and the results are compared with OWASP ZAP against a verified ground truth.

* **Installation guide: [docs/INSTALL.md](docs/INSTALL.md)**
* **Demonstration scenario: [docs/DEMO.md](docs/DEMO.md)**
* Architecture and roadmap: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
* Agents, tools and workflow: [docs/AGENTS.md](docs/AGENTS.md), [docs/TOOLS.md](docs/TOOLS.md), [docs/WORKFLOW.md](docs/WORKFLOW.md)
* Security enforcement and lab execution: [docs/SECURITY.md](docs/SECURITY.md)
* Docker laboratory and OWASP ZAP: [docs/LAB.md](docs/LAB.md)
* REST API, database, scan worker, reports: [docs/API.md](docs/API.md)
* Experimental evaluation (AI vs ZAP): [docs/EVALUATION.md](docs/EVALUATION.md)
* AI infrastructure (worker): [backend/services/worker/README.md](backend/services/worker/README.md)

## Status

| Component | State |
|---|---|
| AI infrastructure: config, logging, LLM provider abstraction, health checks, crew runner | done |
| Seven specialised agents with security profiles, guardrails and per-agent tests | done |
| Safe testing catalogue (`policies/`), safe OpenAPI parser, six read-only agent tools | done |
| Orchestrated seven-agent workflow with the human approval gate | done |
| Deterministic security enforcement (scope/SSRF, request and payload policy, rate limits, hash-chained audit, encrypted synthetic credentials), controlled HTTP executor, lab gate with self-test attestation | done |
| Docker laboratory: Juice Shop, DVWA, Library lab, OWASP ZAP (safe mode, passive only), PostgreSQL, localhost-only portal, isolated networks | done |
| REST API (FastAPI, PostgreSQL, Alembic, background scan worker, RBAC, audit) | done |
| Lab execution through the ZAP proxy (reviewed override `infra/compose.lab-execution.yml`) | done, off by default; a real run needs a human approver |
| Evaluation framework: ground truth with empirical verification, normalization, matching, confusion matrices, metrics, reproducible experiments | done; ZAP baseline recorded, AI column pending a completed lab scan |
| User interface: 11 pages (React, TypeScript, Vite, Tailwind), served by the backend | done |
| Reports: eight-section PDF and JSON export | done |
| Final validation (`make validate`) | done; see docs/INSTALL.md §9 |

## Quick start

```bash
make install && cp backend/services/worker/.env.example backend/services/worker/.env
make provision-model BASE=qwen2.5:14b NUM_CTX=8192   # then set OLLAMA_MODEL in the .env
make health && make test && make security-selftest && make test-api
make frontend-install && make lab-up && make lab-verify
make api-token USER=alice ROLE=analyst && make api-token USER=bob ROLE=approver
# open http://127.0.0.1:8088 and sign in with a token, then follow docs/DEMO.md
make validate
```
