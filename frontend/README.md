# AegisGraph frontend

React + TypeScript + Vite dashboard for the AegisGraph API.

## Run

```bash
# 1. backend (from ../backend) - http://localhost:8000
pip install -r requirements.txt
uvicorn app.main:app

# 2. frontend (from this folder) - http://localhost:5173
npm install
npm run dev
```

The dev server proxies `/api` to `localhost:8000`. If the backend has `AEGIS_API_KEYS` set, start the dev server with `AEGIS_API_KEY=<one of the keys>` (shell environment or `frontend/.env.local`, no `VITE_` prefix): the proxy adds the `Authorization` header, so the key never reaches the browser. AI assessments need `ANTHROPIC_API_KEY` set in the backend's environment; without it investigations still return observed graph data, with the AI step reported as unavailable.

## Checks

```bash
npm run typecheck   # tsc
npm test            # vitest
npm run build       # typecheck + production build
```

The graph starts empty (and is saved by the backend between restarts). Use **Load demo data** (clearly labelled synthetic sample data) or `POST /api/ingest` to add indicators. Investigation history is stored in this browser's localStorage.

For a production-style check, `npm run build && npm run preview` serves the build and keeps the same `/api` proxy. Deploying elsewhere: serve `dist/` from the same origin as the API, or set `AEGIS_CORS_ORIGINS` on the backend to the frontend's origin and route `/api` appropriately. Full documentation (architecture, configuration, limitations): ../README.md.
