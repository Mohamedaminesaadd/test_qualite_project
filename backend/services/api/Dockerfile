# Backend images. Build context: backend/services (see infra/compose.yml).
#
#   target "api"    FastAPI backend. Installs the worker package WITHOUT the agent/LLM
#                   framework: the API needs the enforcement layer, ZAP client, policies and
#                   workflow contracts, never CrewAI (the build fails if CrewAI is present).
#   target "worker" Scan worker: runs the CrewAI multi-agent workflow.
#
# Dependencies are installed from the pyproject files in their own layers, before the source
# is copied, so code changes rebuild in seconds.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin aisec \
 && mkdir -p /app/out && chown aisec /app/out
COPY worker/pyproject.toml /src/worker/pyproject.toml
COPY api/pyproject.toml /src/api/pyproject.toml
# requirements of a pyproject, optionally without some packages
RUN printf '%s\n' \
  'import sys, tomllib' \
  'deps = tomllib.load(open(sys.argv[1], "rb"))["project"]["dependencies"]' \
  'skip = set(sys.argv[2:])' \
  'print("\n".join(d for d in deps if not any(d.lower().startswith(s) for s in skip)))' \
  > /usr/local/bin/pyproject-deps.py

FROM base AS api
RUN python /usr/local/bin/pyproject-deps.py /src/api/pyproject.toml > /tmp/req.txt \
 && pip install --no-compile -r /tmp/req.txt
COPY worker/README.md /src/worker/README.md
COPY worker/src /src/worker/src
COPY api/README.md /src/api/README.md
COPY api/src /src/api/src
RUN pip install --no-compile --no-deps /src/worker /src/api \
 && python -c "import importlib.util as u, sys; sys.exit(1 if u.find_spec('crewai') else 0)" \
 && rm -rf /src
COPY api/alembic.ini /app/alembic.ini
COPY api/migrations /app/migrations
USER 10001
EXPOSE 8000
CMD ["sh", "-c", "alembic -c /app/alembic.ini upgrade head && exec uvicorn aisec_api.main:app --host 0.0.0.0 --port 8000 --no-server-header --no-proxy-headers"]

FROM base AS worker
RUN python /usr/local/bin/pyproject-deps.py /src/worker/pyproject.toml > /tmp/req-worker.txt \
 && python /usr/local/bin/pyproject-deps.py /src/api/pyproject.toml fastapi uvicorn > /tmp/req-api.txt \
 && pip install --no-compile -r /tmp/req-worker.txt -r /tmp/req-api.txt
COPY worker/README.md /src/worker/README.md
COPY worker/src /src/worker/src
COPY api/README.md /src/api/README.md
COPY api/src /src/api/src
RUN pip install --no-compile --no-deps /src/worker /src/api && rm -rf /src
ENV HOME=/tmp CREWAI_STORAGE_DIR=/tmp/crewai
USER 10001
CMD ["aisec-scan-worker"]
