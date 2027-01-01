# PROHORI AI — Production Stack (scaffold)

Migration scaffold: **FastAPI + PostgreSQL (SQLAlchemy) + React/TypeScript/Vite**
wrapping the proven detection core in `../backend/prohori` unchanged.
The live-verified stdlib server (`backend/prohori/server.py`) and vanilla
dashboard (`frontend/index.html`) are untouched and remain the fallback.

## Layout

- `api/main.py` — FastAPI app: `/api/health`, `/api/overview`, `/api/alerts`,
  `/api/incidents`, `/api/mitre`, `POST /api/wazuh/sync`, `POST /api/ai/rag`,
  `/api/soar/auto`. Same response shapes as the proven server.
- `api/models.py` — SQLAlchemy models (events/alerts/incidents/audit) for
  PostgreSQL, mirroring the SQLite schema.
- `frontend/` — React + TypeScript + Vite; fetches `/api/overview` and
  `/api/alerts`, renders KPI cards + alert table.
- `docker-compose.yml` — `postgres` (16-alpine, healthchecked) + `api`.
- `Dockerfile.api`, `requirements.txt`.

## Run (Docker)

```bash
cd production
POSTGRES_PASSWORD='change-me' docker compose up --build
# API: http://localhost:8000/api/health  (docs at /docs)
```

Wazuh/Ollama env pass through compose: `WAZUH_INDEXER_URL`,
`WAZUH_INDEXER_USER`, `WAZUH_INDEXER_PASSWORD`, `OLLAMA_URL`.
Secrets come from the environment only — never commit them.

## Run (local dev)

```bash
pip install -r production/requirements.txt
uvicorn production.api.main:app --reload --port 8000   # from project root

cd production/frontend
npm install
npm run dev        # http://localhost:5173, /api proxied to :8000
npm run build      # type-check + production build
```

## Honest status

- Detection logic is the proven core, not a rewrite.
- Storage: endpoints still read/write through the proven SQLite `Store`;
  PostgreSQL models + compose service are ready, the repository swap is
  the next step. `/api/health` reports this.
- Auth/RBAC, Alembic migrations, and the remaining dashboard panels
  (graph, AI analyst, SOAR, purple team) are not migrated yet.

## Update: PostgreSQL swap + auth (verified with sqlite DATABASE_URL)
- Set `DATABASE_URL` (e.g. `postgresql+psycopg://user:pass@host:5432/prohori`)
  and FastAPI reads/writes events/alerts/incidents/audit through SQLAlchemy
  (`api/repository.py`); without it, falls back to the proven SQLite core.
  RAG vectors still use the SQLite store.
- Auth: `POST /api/auth/register`, `POST /api/auth/login`,
  `GET /api/auth/me`, role dependency `require_permission(...)`
  (example: `GET /api/admin/ping`). PBKDF2 hashing + hashed session tokens
  + lockout, reusing `backend.prohori.advanced/auth` logic.
- Migrate existing data:
  `DATABASE_URL=... python -m production.migrate_sqlite_to_pg [sqlite_path]`
- Verified via TestClient with a temp sqlite `DATABASE_URL`: all endpoints
  200, seeded SSH-brute-force alert detected through the repository, auth
  flow (register/login/me, viewer 403 on admin, no-token 401), migration
  script copied 6 events/1 alert/1 incident with valid audit chain.
  NOT yet verified against a real PostgreSQL server or on vici.
