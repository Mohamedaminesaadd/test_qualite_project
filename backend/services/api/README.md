# aisec-api

FastAPI backend of the platform. In this phase it exposes readiness (PostgreSQL, ZAP, the
external Ollama), the registered lab targets, and OWASP ZAP operations restricted to those
targets: status, normalized alerts, passive scans (persisted in PostgreSQL) and the guarded
active-scan entry point (refused unless a reviewed configuration is pinned).

All endpoints except `GET /health` require `Authorization: Bearer <token>` (the token is read
from `API_TOKEN_FILE`; without it every protected endpoint answers 503, i.e. fails closed).

Run in the lab with Docker Compose (see `docs/LAB.md`), or locally:

```bash
pip install -e backend/services/worker -e "backend/services/api[dev]"
cd backend/services/api && pytest
```
