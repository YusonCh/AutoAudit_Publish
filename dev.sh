#!/usr/bin/env bash
# AutoAudit local development - start the local Django API and Celery worker without running the backend in Docker.
#
# Recommended topology, consistent with the README: LLM and RAG run locally; Docker is only used for the Foundry sandbox.
#
# Recommended split:
#   1) Local backend + worker: ./dev.sh
#   2) Foundry sandbox: sandbox/runner.py starts the local Docker image during audits, not this script
#   3) Frontend: open another terminal, then cd frontend && npm install && npm run dev
#
# Requirements: MySQL, Redis, and RabbitMQ on 127.0.0.1; .venv at the repository root; backend/.env.
# AUTOAUDIT_CELERY_EAGER=0 by default, so audit jobs run asynchronously through RabbitMQ.
#
# Foundry image: if Docker is available and autoaudit-foundry-sandbox:latest is missing, this runs automatically:
#   docker compose -f sandbox/docker-compose.yml build foundry-sandbox
# Optional environment variables:
#   SKIP_FOUNDRY_IMAGE_BUILD=1 - skip image checks/builds; useful for API-only work, but audit sandboxing will fail
#   AUTOAUDIT_REBUILD_FOUNDRY_IMAGE=1 - force an image rebuild every time
#   AUTOAUDIT_CELERY_EAGER=1 - synchronous mode; audits run in the runserver process without RabbitMQ
#   CELERY_CONCURRENCY=2 - local worker concurrency, default 2, to avoid Chroma/RAG initialization contention
#
# Usage: run ./dev.sh from the repository root.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── cleanup: kill background Celery worker on exit ──────────────────────────
_cleanup() {
  if [[ -n "${WORKER_PID:-}" ]] && kill -0 "$WORKER_PID" 2>/dev/null; then
    echo "[dev.sh] Stopping Celery worker (pid=$WORKER_PID)"
    kill "$WORKER_PID" 2>/dev/null || true
    wait "$WORKER_PID" 2>/dev/null || true
  fi
}
trap _cleanup EXIT

# -- Foundry sandbox image ----------------------------------------------------
_ensure_foundry_sandbox_image() {
  if [[ "${SKIP_FOUNDRY_IMAGE_BUILD:-}" == "1" ]]; then
    echo "[dev.sh] Skipped Foundry image check/build (SKIP_FOUNDRY_IMAGE_BUILD=1)"
    return 0
  fi
  if ! command -v docker >/dev/null 2>&1; then
    echo "[dev.sh] Docker was not found; skipping Foundry image setup. Audit sandboxing requires Docker and the image."
    return 0
  fi
  if ! docker info >/dev/null 2>&1; then
    echo "[dev.sh] Docker is not running; skipping Foundry image build"
    return 0
  fi
  local compose_file="$ROOT/sandbox/docker-compose.yml"
  if [[ ! -f "$compose_file" ]]; then
    echo "[dev.sh] Missing $compose_file" >&2
    return 1
  fi
  if docker image inspect autoaudit-foundry-sandbox:latest >/dev/null 2>&1 && [[ "${AUTOAUDIT_REBUILD_FOUNDRY_IMAGE:-}" != "1" ]]; then
    echo "[dev.sh] Foundry image already exists: autoaudit-foundry-sandbox:latest"
    return 0
  fi
  echo "[dev.sh] Building Foundry sandbox image (sandbox/docker-compose.yml)..."
  docker compose -f "$compose_file" build foundry-sandbox
}

_ensure_foundry_sandbox_image

cd "$ROOT/backend"

PY="$ROOT/.venv/bin/python"
if [[ ! -x "$PY" ]]; then
  echo "Executable not found: $PY. Create a venv at the repository root and run pip install -r requirements.txt."
  exit 1
fi

if [[ ! -f .env ]]; then
  echo "Run first: cp .env.example .env"
  exit 1
fi

# -- Port checks --------------------------------------------------------------
if ! nc -z 127.0.0.1 3306 2>/dev/null; then
  echo "MySQL is not listening on 127.0.0.1:3306. Start local MySQL first, for example: brew services start mysql"
  exit 1
fi
if ! nc -z 127.0.0.1 6379 2>/dev/null; then
  echo "Redis is not listening on 127.0.0.1:6379. Start it first, for example: brew services start redis"
  exit 1
fi
if ! nc -z 127.0.0.1 5672 2>/dev/null; then
  echo "RabbitMQ is not listening on 127.0.0.1:5672. Start it first, for example: brew services start rabbitmq"
  exit 1
fi

RUNSERVER_PORT="${RUNSERVER_PORT:-8000}"
CELERY_CONCURRENCY="${CELERY_CONCURRENCY:-2}"
if nc -z 127.0.0.1 "$RUNSERVER_PORT" 2>/dev/null; then
  echo "Port ${RUNSERVER_PORT} is already in use, so Django cannot start. Stop the owning process first, for example:"
  echo "  lsof -nP -iTCP:${RUNSERVER_PORT} -sTCP:LISTEN"
  echo "To use another port: RUNSERVER_PORT=8001 ./dev.sh"
  exit 1
fi

export DJANGO_SETTINGS_MODULE=config.settings

# -- Migrations and demo user -------------------------------------------------
"$PY" manage.py migrate --noinput
"$PY" manage.py create_demo_user

# -- Start Celery worker in the background -----------------------------------
echo "[dev.sh] Starting Celery worker ..."
export PYTHONPATH="$ROOT"
export TOKENIZERS_PARALLELISM=false
export OMP_NUM_THREADS=1
"$ROOT/.venv/bin/celery" -A config.celery.app worker \
  -Q default \
  --loglevel=warning \
  --pool=threads \
  --concurrency="$CELERY_CONCURRENCY" \
  &
WORKER_PID=$!
echo "[dev.sh] Celery worker started (pid=$WORKER_PID)"

# -- Start Django runserver in the foreground --------------------------------
echo "Django: http://127.0.0.1:${RUNSERVER_PORT}  |  In another terminal: cd frontend && npm run dev"
"$PY" manage.py runserver "0.0.0.0:${RUNSERVER_PORT}"
