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

Phases 11-14c below were built after the original prototype (commit subjects, not original plan numbers; see `docs/PLAN-v2.md`):
- PostgreSQL 16 + pgvector (`pgvector/pgvector:pg16`) persistence, migration runner (001-008: 004 pgvector knowledge, 005 proposals, 006 token expiry and admin role, 007 idempotency, 008 intel cache), append-only audit log - done (`43cc450`)
- Per-user tokens, owner-scoped history, revocation; later expiry (`AEGIS_TOKEN_TTL_DAYS`, default 90), atomic rotation (`POST /api/tokens/rotate`), admin role (migration 006) and per-user graph isolation - done (`559eeef`, `1bb68b0`, `ba61ec5`)
- Submission validation and static features; guarded URLhaus/AbuseIPDB providers with cache - done (`5a90fa4`, `cb613c8`, `251c035`)
- RAG retrieval, LangGraph fixed workflow, deterministic risk-v1 engine, proposals/approvals/export - done (`c2724a6`, `58d6938`, `eca5c83`, `3f0c9ef`)
- Frontend investigation UI and history; CI quality gates, licence/security docs - done (`b9c954d`..`00a9f15`, `ee71d5f`, `4df189c`)
- 14a: investigation-run and threat-intel reliability - done (`60e86fc`, `7c0dfbd`)
- 14b-14c: hash/CVE/actor submission kinds; evidence dedupe, provenance, freshness, 60-item prompt cap - done (`349eae0`; re-measured 2026-12-05 without Docker: ruff clean, 758 backend passed / 1 failed (OpenAPI contract drift under FastAPI 0.165.0) / 187 skipped, 134 frontend passed)

Not built, deliberately out of scope: phishing classifier, Neo4j. Open (see README Limitations): CI has run only twice on GitHub (1 failure, 1 success, 2026-12-04), no live Claude or threat-intel verification, SQLite graph is single-process. Done since: live NVIDIA NIM tool-call smoke (2026-12-04) and a 3-scenario investigation run (2026-12-05, `docs/evals/nvidia_nim_3scenarios.json`; no PostgreSQL, synthetic intel).

Stack: Python 3.11, FastAPI, pydantic, LangGraph, PostgreSQL 16 + pgvector, networkx + sqlite3 (indicator graph), Anthropic SDK and NVIDIA NIM (OpenAI-compatible, `AEGIS_LLM_PROVIDER=nvidia`); React, TypeScript, Vite; pytest, vitest.
