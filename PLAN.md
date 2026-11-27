# AegisGraph — Implementation Plan

Agentic cybersecurity & threat-intelligence platform: ingest threat data -> build knowledge graph -> agents triage, correlate, and explain.

## Layout
- backend/app/ingest   – feed/IOC parsers (validate + normalize)
- backend/app/graph    – in-memory graph store (networkx) + SQLite persistence
- backend/app/agents   – agent loop, Claude adapter, triage / correlation / report workflows
- backend/app/api      – HTTP routes; app/security.py = API-key auth + rate limiting
- backend/tests        – per-phase tests
- frontend             – React + TypeScript + Vite dashboard (+ nginx.conf.template for the container)
- docker-compose.yml   – backend + frontend containers, SQLite in a named volume
- data/samples         – small synthetic sample feeds
- docs                 – notes

## Phases (status)
1. Foundation: FastAPI app, config, health, pytest - done
2. Data model + ingest: indicator models, sample-feed parser - done
3. Graph store: networkx, queries, relationship validation - done
4. Agent core: tool-using loop, Claude adapter (mock-tested only) - done
5. Investigation agents: triage, correlation, report - done
6. API layer: ingest, investigate, indicators, graph, health - done
7. Frontend: React + TS + Vite dashboard - done
8. Hardening + docs: validation limits, CORS, structured logging, README - done
9. Persistence + API protection: SQLite write-through graph store (stdlib, no new dependency), bearer API keys, rate limits (per-IP general, per-key on the AI endpoint) - done
10. Docker + deployment readiness: Dockerfiles (backend, frontend/nginx), docker-compose.yml with a persistent volume, health checks, key injected by nginx - files written; images NOT built or run (no container engine available; see README Limitations)

Open (see README Limitations): building and running the Docker setup, live verification of the Claude integration, multi-process or server-database storage, per-user auth, server-side report history, automated and cross-browser testing of the UI.

Stack: Python 3.11, FastAPI, pydantic, networkx, sqlite3 (stdlib), Anthropic SDK; React, TypeScript, Vite; pytest, vitest.
