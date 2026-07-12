# AutoAudit

AutoAudit is a smart-contract audit platform for Solidity contracts. It combines a Django REST backend, a React/Vite frontend, RAG and knowledge-graph evidence retrieval, LangGraph-style audit/generation/fix workflows, and a Docker Foundry sandbox for PoC verification.

The current project focus is audit accuracy: quick mode checks whether the system can identify likely vulnerabilities, while deep mode continues through PoC generation, MCP sandbox execution, optional PoC repair, and audit-gate reporting. Fix generation is available as a user-selected follow-up flow, but it is not required for audit evaluation.

## What Is Included

| Area | Current implementation |
| --- | --- |
| Backend | Django + DRF + JWT + Celery, with MySQL persistence and Redis/RabbitMQ infrastructure |
| Frontend | React 18 + Vite + TypeScript + Tailwind, with audit, generation, fix, chat, ops, tools, docs, and settings pages |
| Audit workflow | KG/RAG evidence, candidate findings, LLM verification, PoC generation, MCP Foundry sandbox, audit gate, debate/report output |
| Generation workflow | Pattern matching, contract generation, validation package, generated-contract audit, repair loop, sandbox verification |
| Fix workflow | Vulnerability classification, patch generation, re-audit, repair-from-audit loop, final report |
| RAG | ChromaDB vector stores with BGE embeddings and Solidity/security corpus retrieval |
| Knowledge graph | `knowdit_kg.db` plus KG mapping stage used by audit and step evaluation |
| Sandbox | Docker image `autoaudit-foundry-sandbox:latest`, Foundry `forge test`, MCP-style sandbox tools, repair/gas/health support |
| Eval framework | Verified contract dataset, LLM Judge semantic matching, quick/deep evaluation, step evaluation, cross-model comparison |
| Testing | pytest/Django tests for backend and workflows, Vitest/Testing Library for frontend, GitHub Actions CI |

## Repository Layout

```text
AutoAudit/
├── backend/                 # Django project and application modules
│   ├── apps/
│   │   ├── agents/          # Audit workflow nodes and graph
│   │   ├── audits/          # Audit jobs, reports, gate/manual review APIs
│   │   ├── generation/      # Contract generation workflow
│   │   ├── fix/             # Fix workflow
│   │   ├── iam/             # User LLM config, model whitelist, encrypted API keys
│   │   ├── chat/            # Chat and SSE streaming
│   │   ├── tools/           # Tool registry and sandbox client
│   │   └── ops/             # Health, metrics, usage, job stats
│   └── config/              # Django settings, URLs, Celery app
├── frontend/                # Vite React application
├── rag/                     # Chroma/RAG data, retrievers, crawlers, test cases
├── eval/                    # Evaluation framework, datasets, metrics, reports, CLIs
├── sandbox/                 # Foundry sandbox runner, Docker build, MCP server
├── docs/                    # Four maintained docs: rag, agent, function stats, sandbox
├── tests/                   # Root-level pytest suite
├── requirements.txt         # Python 3.12 dependencies
└── dev.sh                   # Local backend + Celery startup script
```

## Requirements

Use Python 3.12 as the project baseline.

| Dependency | Recommended version | Why it is needed |
| --- | --- | --- |
| Python | 3.12 | Backend, RAG, eval, sandbox client |
| Node.js | 20 LTS recommended | Frontend dev/build/test |
| MySQL | 8.0 | Django persistence and database tests |
| Redis | 7+ | Cache, Celery result backend, memory buffer |
| RabbitMQ | 3.x | Celery broker for async audit jobs |
| Docker Desktop | Current stable | Foundry sandbox container |
| npm | Lockfile-based install via `npm ci` | Frontend dependencies |

On macOS, the local services can be installed with Homebrew:

```bash
brew install mysql redis rabbitmq
brew services start mysql
brew services start redis
brew services start rabbitmq
```

Create the application database before starting Django:

```sql
CREATE DATABASE autoaudit CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

## Configuration

### Backend Environment

Create `backend/.env` from the example:

```bash
cp backend/.env.example backend/.env
```

Set at least the database and Django values:

```ini
DJANGO_DEBUG=1
MYSQL_HOST=127.0.0.1
MYSQL_PORT=3306
MYSQL_DATABASE=autoaudit
MYSQL_USER=autoaudit
MYSQL_PASSWORD=autoaudit
REDIS_URL=redis://127.0.0.1:6379/0
CELERY_RESULT_BACKEND=redis://127.0.0.1:6379/1
CELERY_BROKER_URL=amqp://guest:guest@127.0.0.1:5672//
AUTOAUDIT_CELERY_EAGER=0
```

LLM keys can be configured in either place:

| Scope | How it works |
| --- | --- |
| Server default key | Set `AUTOAUDIT_DEFAULT_DEEPSEEK_API_KEY` in `backend/.env`; used when a user has no personal key |
| User key | The frontend Settings page stores the user's provider key through `/api/iam/llm-config/`; backend encrypts it |
| Eval keys | `eval/.env` can hold benchmark-only keys such as `DEEPSEEK_API_KEY` and `SILICONFLOW_API_KEY` |

The current supported model IDs are:

```text
deepseek-v4-flash
deepseek-chat
deepseek-v4-pro
kimi-k2.5
Pro/moonshotai/Kimi-K2.6
Pro/zai-org/GLM-5.1
qwen-plus
qwen-turbo
qwen-max
```

Legacy `v4-flash` and `v4-pro` inputs are accepted and normalized to `deepseek-v4-flash` and `deepseek-v4-pro`.

### Frontend Environment

Create `frontend/.env` from the example:

```bash
cp frontend/.env.example frontend/.env
```

For local development:

```ini
VITE_API_BASE_URL=http://localhost:8000
```

### Evaluation Environment

Create `eval/.env` when running benchmark/eval CLIs:

```bash
cp eval/.env.example eval/.env
```

Typical values:

```ini
AUTOAUDIT_API_URL=http://127.0.0.1:8000/api
AUTOAUDIT_USER=test
AUTOAUDIT_PASS=test123456
DEEPSEEK_API_KEY=...
SILICONFLOW_API_KEY=...
```

## Install

From the repository root:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cd frontend
npm ci
cd ..
```

If your network cannot access npm/PyPI directly, configure your package manager mirror first. Do not commit generated caches, `frontend/dist`, or coverage output.

## Run Locally

Start the backend API and Celery worker:

```bash
./dev.sh
```

`dev.sh` performs these steps:

1. Checks the Foundry sandbox Docker image, unless `SKIP_FOUNDRY_IMAGE_BUILD=1` is set.
2. Checks MySQL, Redis, and RabbitMQ on localhost.
3. Runs Django migrations.
4. Creates or resets the demo user.
5. Starts a Celery worker on queue `default`.
6. Starts Django on `http://127.0.0.1:8000`.

Start the frontend in another terminal:

```bash
cd frontend
npm run dev
```

Open:

```text
http://127.0.0.1:5173
```

Demo login:

```text
username: test
password: test123456
```

Useful health checks:

```bash
curl http://127.0.0.1:8000/api/ops/health/
curl -I http://127.0.0.1:5173/
```

## Sandbox

Build the Foundry sandbox image:

```bash
docker compose -f sandbox/docker-compose.yml build foundry-sandbox
```

The expected image tag is:

```text
autoaudit-foundry-sandbox:latest
```

Deep audit mode uses the sandbox through the internal registry path:

```python
from apps.tools.runtime.sandbox_client import run_forge_test_mcp
```

The primary helper calls `run_forge_test`, which accepts PoC Solidity, optional target contract source, optional fork settings, and `max_retries` for internal PoC repair. The sandbox category also exposes `repair_poc`, `gas_profile`, and `sandbox_health` for explicit orchestration and diagnostics. Audit and generation workflows should use `run_forge_test_mcp()` or `invoke_sandbox_tool()` instead of hand-parsing registry output.

For stricter local/offline execution:

```bash
export AUTOAUDIT_STRICT_OFFLINE_SANDBOX=1
```

See [docs/sandbox.md](./docs/sandbox.md) for details.

## Audit Modes

| Mode | What it does | Use when |
| --- | --- | --- |
| `quick` | Runs evidence retrieval and LLM audit without Docker sandbox verification | Fast iteration, model comparison, large eval batches |
| `deep` | Runs the full chain: KG/RAG, candidate findings, LLM PoC, Foundry sandbox, optional repair, gas/profile-style metadata, audit gate | End-to-end audit validation and final confidence checks |

Extra recall is acceptable in evaluation; the important question is whether the audit output includes the correct vulnerability. LLM Judge and the eval metrics compare the generated report/finding content against ground truth semantically instead of requiring brittle string equality.

## Evaluation Framework

The main eval dataset contains verified contracts and metadata:

```text
eval/dataset/contracts/verified/
eval/dataset/metadata/verified/
```

Run prerequisite checks:

```bash
.venv/bin/python eval/scripts/check_prereqs.py
.venv/bin/python eval/scripts/check_prereqs.py --task1
.venv/bin/python eval/scripts/check_prereqs.py --task2
```

Single-model examples:

```bash
# Quick audit evaluation
.venv/bin/python eval/scripts/run_evaluation.py --mode quick --vuln-count 10 --llm-judge

# Full deep audit evaluation
.venv/bin/python eval/scripts/run_evaluation.py --mode deep --safe-count 5 --vuln-count 25 --llm-judge

# Detection-only is the default; fix is opt-in
.venv/bin/python eval/scripts/run_evaluation.py --mode quick --vuln-count 10

# Include fix evaluation only when explicitly needed
.venv/bin/python eval/scripts/run_evaluation.py --mode deep --vuln-count 10 --with-fix
```

Cross-model examples:

```bash
.venv/bin/python eval/scripts/run_evaluation.py \
  --cross-model \
  --models deepseek-v4-pro,Pro/zai-org/GLM-5.1,Pro/moonshotai/Kimi-K2.6 \
  --mode quick \
  --vuln-count 10 \
  --llm-judge
```

Step-by-step evaluation:

```bash
.venv/bin/python eval/scripts/step_eval.py --mode quick --limit 5
.venv/bin/python eval/scripts/step_eval.py --mode deep --limit 5 --agent-loop
```

Reports are written under:

```text
eval/report/output/
eval/output/step_results/
```

These directories are local run outputs and are ignored by Git.

The eval commands above are the maintained entry points. Generated reports are local outputs and are ignored by Git.

## Testing

Backend and workflow tests:

```bash
DJANGO_SETTINGS_MODULE=config.settings \
DJANGO_SECRET_KEY=ci-insecure-test-key-please-change-in-production \
DJANGO_DEBUG=1 \
DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1 \
AUTOAUDIT_CELERY_EAGER=1 \
CELERY_BROKER_URL=memory:// \
.venv/bin/python -m pytest --tb=short --strict-markers --color=yes -p no:warnings -v
```

Focused core validation used for local workflow checks:

```bash
DJANGO_SETTINGS_MODULE=config.settings \
DJANGO_SECRET_KEY=ci-insecure-test-key-please-change-in-production \
DJANGO_DEBUG=1 \
DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1 \
AUTOAUDIT_CELERY_EAGER=1 \
CELERY_BROKER_URL=memory:// \
.venv/bin/python -m pytest \
  tests/test_audit_mode.py \
  tests/test_agent_mcp_tools.py \
  tests/test_sandbox.py \
  tests/test_integration.py \
  tests/test_audit_list_filtering.py \
  tests/test_audit_manual_review.py \
  tests/test_fix_target_filtering.py \
  tests/test_eval_script_windows_safe.py \
  --tb=short --strict-markers --color=yes -p no:warnings -v
```

Frontend validation:

```bash
cd frontend
npm run lint
npm run test:coverage
npm run build
```

Current frontend coverage is intentionally narrow and centered on shared UI/utilities. Treat the coverage output as a signal for where tests exist, not as a release quality gate yet.

## CI

GitHub Actions runs two jobs:

| Job | What it does |
| --- | --- |
| Python 3.12 | Installs `requirements.txt`, starts MySQL/Redis services, runs migrations, then runs pytest |
| Frontend | Runs `npm ci`, ESLint, Vitest coverage |

CI currently allows frontend lint to be non-blocking in the workflow file, but the local `npm run lint` command is expected to pass.

## Verified Local Flow

The following flow was verified locally against the current project content:

```bash
# Backend/service prerequisites
nc -zv 127.0.0.1 3306
nc -zv 127.0.0.1 6379
nc -zv 127.0.0.1 5672

# Django
.venv/bin/python backend/manage.py check
.venv/bin/python backend/manage.py migrate --noinput
SKIP_FOUNDRY_IMAGE_BUILD=1 ./dev.sh
curl http://127.0.0.1:8000/api/ops/health/

# Frontend
cd frontend
npm ci
npm run lint
npm run test:coverage
npm run build
npm run dev -- --host 127.0.0.1

# Eval prerequisites
.venv/bin/python eval/scripts/check_prereqs.py --task1
```

Expected endpoints:

```text
Backend:  http://127.0.0.1:8000
Frontend: http://127.0.0.1:5173
Health:   http://127.0.0.1:8000/api/ops/health/
```

## Docs

| Document | Purpose |
| --- | --- |
| [docs/rag.md](./docs/rag.md) | RAG knowledge base and retrieval |
| [docs/agent.md](./docs/agent.md) | Agent, audit, generation, fix, HITL, and runtime state |
| [docs/sandbox.md](./docs/sandbox.md) | Foundry sandbox and MCP tool contract |

## Common Issues

### `Operation not permitted` when connecting to localhost

This can happen inside a restricted execution sandbox. The services may be running correctly, but the sandbox blocks local socket access. Run the same command in a normal terminal, or grant the command permission when prompted.

### `ModuleNotFoundError: No module named 'eval'`

Run eval scripts from the repository root with `.venv/bin/python eval/scripts/...`, or from `eval/` with `../.venv/bin/python scripts/...`. The scripts now add the repository root to `sys.path` for direct execution.

### `Docker sandbox image not found`

Build the image:

```bash
docker compose -f sandbox/docker-compose.yml build foundry-sandbox
docker image inspect autoaudit-foundry-sandbox:latest
```

### Eval says SiliconFlow key is missing

Task 2/cross-model evaluation needs Kimi/GLM/Qwen access through `SILICONFLOW_API_KEY`. Task 1 deep evaluation can pass without it if only DeepSeek/default audit is used.

### HuggingFace or npm download errors

RAG embedding models and frontend dependencies may require network access on first install. Configure mirrors or run in an environment with package/model download access.

### Why is fix not part of the default eval?

The main evaluation target is whether AutoAudit can audit correctly. Fix is a separate user-selected workflow, so eval only runs fix when `--with-fix` is explicitly provided.
