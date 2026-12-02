# AI-Assisted API Security Testing Platform — developer commands.
# Worker commands run from backend/services/worker so its .env is picked up.

PYTHON  ?= python3
VENV    := backend/.venv
BIN     := $(abspath $(VENV))/bin
WORKER  := backend/services/worker
BASE    ?=
NUM_CTX ?=

.PHONY: help install lint format test test-integration health health-deep agents provision-model demo demo-json campaign-plan campaign-demo test-security security-selftest security-status compose-check test-api api-token lab-secrets lab-up lab-ps lab-verify lab-down zap-demo clean

help:
	@echo "install            create $(VENV) and install aisec-worker[dev]"
	@echo "lint / format      ruff check / ruff format"
	@echo "test               unit tests (no Ollama needed)"
	@echo "test-integration   live tests against Ollama (slow on CPU)"
	@echo "health[-deep]      Ollama + model health check (deep = inference probe)"
	@echo "agents             list the seven agents and their definitions"
	@echo "provision-model    BASE=qwen2.5:14b [NUM_CTX=8192] -> model with baked-in context"
	@echo "demo / demo-json   two-agent endpoint review (summary / full JSON)"
	@echo "campaign-plan      seven-agent campaign on the mock API: steps 1-5, then awaits approval"
	@echo "campaign-demo      plan + interactive human approval + simulated execution + report"
	@echo "test-security      the must-pass security suite (scope, SSRF, redirects, payloads, ...)"
	@echo "security-selftest  run that suite and write the attestation the lab gate requires"
	@echo "security-status    lab gate, registered lab targets, audit chain"
	@echo "compose-check      validate infra/compose.yml (network isolation) without starting it"
	@echo "test-api           backend integration tests (starts a disposable PostgreSQL in Docker)"
	@echo "api-token          USER=alice ROLE=analyst -> print a new API token (stored hashed)"
	@echo "lab-secrets        create infra/secrets/* (ZAP key, API token, DB password)"
	@echo "lab-up / lab-down  start (and wait until healthy) / remove the Docker lab"
	@echo "lab-ps             service state and health"
	@echo "lab-verify         prove on the running lab that nothing escapes it"
	@echo "zap-demo           passive-scan demonstration on Juice Shop through ZAP"

$(VENV)/bin/python:
	$(PYTHON) -m venv $(VENV)
	$(BIN)/python -m pip install --upgrade pip

install: $(VENV)/bin/python
	$(BIN)/pip install -e "$(WORKER)[dev]"
	$(BIN)/pip install --no-deps -e backend/services/api
	$(BIN)/pip install "fastapi>=0.115,<1" "uvicorn>=0.30,<1" "psycopg[binary]>=3.2,<4"

lint:
	cd $(WORKER) && $(BIN)/ruff check src tests && $(BIN)/ruff format --check src tests

format:
	cd $(WORKER) && $(BIN)/ruff check --fix src tests && $(BIN)/ruff format src tests

test:
	cd $(WORKER) && $(BIN)/pytest

test-integration:
	cd $(WORKER) && $(BIN)/pytest -m integration -v -s

health:
	cd $(WORKER) && $(BIN)/aisec-worker health

health-deep:
	cd $(WORKER) && $(BIN)/aisec-worker health --deep

agents:
	cd $(WORKER) && $(BIN)/aisec-worker agents

provision-model:
	@test -n "$(BASE)" || (echo "usage: make provision-model BASE=<installed model> [NUM_CTX=8192]"; exit 2)
	cd $(WORKER) && $(BIN)/aisec-worker provision-model --base $(BASE) $(if $(NUM_CTX),--num-ctx $(NUM_CTX))

demo:
	cd $(WORKER) && $(BIN)/aisec-worker demo --output out/demo-review.json

demo-json:
	cd $(WORKER) && $(BIN)/aisec-worker demo --json

campaign-plan:
	cd $(WORKER) && $(BIN)/aisec-worker campaign plan

campaign-demo:
	cd $(WORKER) && $(BIN)/aisec-worker campaign demo

test-security:
	cd $(WORKER) && $(BIN)/pytest tests/security -q

security-selftest:
	cd $(WORKER) && $(BIN)/aisec-worker security selftest

security-status:
	cd $(WORKER) && $(BIN)/aisec-worker security status

compose-check:
	docker compose -f infra/compose.yml config --quiet && echo "infra/compose.yml is valid"

LAB := docker compose -f infra/compose.yml
ZAP_ENV := ZAP_API_URL=http://127.0.0.1:8090 ZAP_API_KEY_FILE=$(abspath infra/secrets/zap_api_key.txt)

test-api:
	cd backend/services/api && $(BIN)/pytest -q

api-token:
	$(LAB) exec api aisec-api-admin issue-token --user $(USER) --role $(ROLE)

lab-secrets:
	infra/scripts/init-secrets.sh

lab-up: lab-secrets
	$(LAB) up -d --build --wait

lab-ps:
	$(LAB) ps

lab-verify:
	infra/scripts/verify-lab-isolation.sh

lab-down:
	$(LAB) down

zap-demo:
	cd $(WORKER) && $(ZAP_ENV) $(BIN)/aisec-worker zap demo --target juice-shop

clean:
	find backend -name __pycache__ -type d -prune -exec rm -rf {} +
	rm -rf $(WORKER)/.pytest_cache $(WORKER)/.ruff_cache $(WORKER)/out
