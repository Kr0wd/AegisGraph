<div align="center">

# AegisGraph

**Threat-intel investigation where evidence, verdict and AI narrative stay three separate, auditable things.**

[![CI](https://img.shields.io/github/actions/workflow/status/Kr0wd/AegisGraph/ci.yml?label=CI)](https://github.com/Kr0wd/AegisGraph/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/tag/Kr0wd/AegisGraph?label=release)](https://github.com/Kr0wd/AegisGraph/tags)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

</div>

> Working prototype, all bundled sample data is synthetic. The live Claude path and live URLhaus/AbuseIPDB calls have
> **never been run**. The live NVIDIA NIM path has been exercised (a tool-call smoke check and a 3-scenario run, see
> [Verified Live NVIDIA NIM Evaluation](#verified-live-nvidia-nim-evaluation)). The CI workflow has run on GitHub twice
> (one failure, one success, 2026-12-04). See [Limitations](docs/REFERENCE.md#limitations).

## Why It Exists

- **Problem:** an LLM asked "is this IOC malicious?" answers confidently from thin evidence.
- **Fix:** evidence, verdict and narrative are produced separately. The verdict comes from deterministic rules (`risk-v1`), and the LLM only explains it.
- **Safety:** a narrative that contradicts the verdict is flagged. Approving a block proposal only records a decision, so nothing is blocked or sent.

## Architecture

```mermaid
flowchart LR
    UI["React + Vite UI"] --> API["FastAPI<br/>request id, size limit,<br/>rate limit, token auth"]
    API --> SUB["ingest/submission.py<br/>classify + SSRF check"]
    SUB --> F["features"]
    F --> I["intel<br/>URLhaus, AbuseIPDB"]
    I --> R["RAG<br/>pgvector"]
    R --> N["bounded AI narrative"]
    N --> K["risk-v1<br/>deterministic verdict"]
    EV["evidence.py<br/>dedupe, freshness,<br/>60-item prompt cap"] --> N
    K --> PG[("PostgreSQL 16 + pgvector<br/>users and tokens, investigations,<br/>proposals, audit_log append-only,<br/>knowledge, intel cache")]
    API --> GS[("GraphStore in memory<br/>to SQLite aegis.db")]
    K --> PR["Proposals<br/>owner approval, records only"]
```

The steps from `features` to `risk-v1` are the fixed LangGraph workflow in `backend/app/agents/graph.py`.

## Engineering Guarantees

| Area | Guarantee | Where |
|---|---|---|
| Verdict | Comes from rules over evidence (`risk-v1`); the LLM never sets it, and a contradicting narrative is flagged | `backend/app/risk`, `agents/` |
| Prompt cost | Identical claims count once, stale intel is labelled, prompt capped at 60 evidence items and the truncation is reported | `backend/app/evidence.py` |
| Authentication | Per-user tokens stored as SHA-256 only, expire (default 90 days), rotate atomically (old token revoked in the same transaction) | `backend/app/db`, `POST /api/tokens/rotate` |
| Audit | `audit_log` is append-only at the database level; token events are logged by id, never by value | `backend/app/db/migrations/001_init.sql` |
| Idempotency | `Idempotency-Key` returns the finished report (same `run_id`); same key with another target is `422` | `POST /api/submissions` |
| Recovery | A run pending past `AEGIS_RUN_STALE_MINUTES` (default 60) is marked failed at startup and on a timer | `backend/app/agents` |
| Privacy | Emails are stored as `***@domain` only; a user sees only their own investigations (others get the same 404) | `backend/app/api` |
| Retrieval | Similarity threshold 0.70, calibrated on 22 synthetic queries against a 429-chunk corpus (margin is thin) | `backend/app/rag` |
| Tests | Backend, no Postgres (2026-12-05): 758 passed, 1 failed, 187 skipped (946 collected; 485 static `def test_`). Frontend: 134 passed (82 `it(`/`test(` plus 10 `.each` blocks). Ruff clean. The 1 failure is `test_openapi_schema_matches_the_contract` (installed FastAPI 0.165.0 adds `additionalProperties: true` to `GET /api/graph`). 186 skips need `AEGIS_TEST_POSTGRES_URL`, 1 needs `AEGIS_TEST_REAL_EMBEDDINGS=1`. See [Tests and checks](docs/REFERENCE.md#tests-and-checks) | `make check` |

All LLM tests use mocked clients, so no key or network is needed.

## Quick Start

```bash
git clone https://github.com/Kr0wd/AegisGraph.git && cd AegisGraph
cp .env.example .env     # set POSTGRES_PASSWORD (required); ANTHROPIC_API_KEY or AEGIS_NVIDIA_API_KEY (AEGIS_LLM_PROVIDER=nvidia) is optional
docker compose up --build   # UI on http://localhost:8080, bound to 127.0.0.1
```

Then create the schema and a first user, and paste the printed token into the UI:

```bash
docker compose exec backend python -m app.db.migrate
docker compose exec backend python -m app.db.users add <name>
```

Without Docker, run the backend and frontend by hand: see [Setup and run](docs/REFERENCE.md#setup-and-run-local).
Checks: `make test`, `make lint`, `make check` (everything CI runs, needs Docker for a disposable pgvector database).

## Project Layout

```text
AegisGraph/
├── backend/
│   ├── app/
│   │   ├── main.py, config.py, security.py   # app factory, settings, auth
│   │   ├── api/routers/                      # thin FastAPI layer
│   │   ├── agents/                           # LangGraph workflow + Claude adapter
│   │   ├── features/  intel/  rag/  risk/    # evidence sources and the risk-v1 engine
│   │   ├── graph/                            # GraphStore (memory) + SqliteGraphDB
│   │   ├── ingest/                           # feed parser, submission classifier
│   │   └── db/                               # migrations, users CLI, audit log
│   ├── knowledge/                            # RAG corpus (MITRE ATT&CK subset, RFCs)
│   └── tests/
├── frontend/                                 # React + TypeScript + Vite UI
├── scripts/check.py                          # everything CI runs
├── data/samples/                             # synthetic indicators
├── docs/                                     # REFERENCE.md (full README), STUDY_GUIDE.md, PLAN-v2.md, evals/
├── docker-compose.yml  Makefile
└── LICENSE  NOTICE  SECURITY.md  PLAN.md
```

## Verified Live NVIDIA NIM Evaluation

Model `nvidia/nemotron-3.5-super-vl-120b-a12b` through `AEGIS_LLM_PROVIDER=nvidia`. Two live checks exist; neither used a database or a live threat-intel service.

1. **2026-12-04 tool-call smoke check:** one real call with a single `lookup` tool returned `stop_reason=tool_use` and a parsed tool call. This verifies auth, request shape and tool-call parsing only.
2. **2026-12-05 investigation run, 3 scenarios, 1 trial** ([`docs/evals/nvidia_nim_3scenarios.json`](docs/evals/nvidia_nim_3scenarios.json), no key or headers). It ran the real LangGraph agent and real `NvidiaClient`, with SYNTHETIC intel from the local mock server and the bundled corpus retrieved by an in-memory cosine search over real `bge-small` embeddings. That retriever stands in for pgvector (no PostgreSQL was available), so the pgvector store itself was not exercised.

| Scenario | Target (synthetic) | Verdict (deterministic) | Narrative kept | Seconds | Tokens in / out |
|---|---|---|---|---|---|
| suspicious URL | `http://malware-download.example.test/payload.exe` | reported_malicious | yes, 31 citations valid | 12.323 | 9860 / 544 |
| suspicious IP | `45.77.65.66` | reported_malicious | yes, 6 citations valid | 3.764 | 9467 / 314 |
| benign domain | `example.org` | no_listing_found | **no: discarded as contradicting the verdict** | 3.48 | 7973 / 388 |

Aggregate: narrative schema and consistency pass rate 0.6667 (2 of 3), 3 of 3 runs completed, 6 model calls with 0 HTTP errors, mean investigation time 6.522 s, 27300 input / 1246 output tokens.

Reading it honestly: the deterministic verdicts came from the risk engine, not the model. On the benign domain the model's narrative contradicted the computed verdict, and the guard discarded it and recorded a gap, which is the designed behaviour but also a miss for the model. n=3 is a smoke-level sample, not a benchmark. A first attempt used the reserved address `203.0.113.66`; the non-public-host guard blocked both providers, so that scenario was invalid and all three were re-run with a public-range address (sent only to the local mock). The Claude path remains unverified live.

## More

[Full reference](docs/REFERENCE.md) (config, API, token lifecycle, Docker, limitations, licences) ·
[Study guide](docs/STUDY_GUIDE.md) · [Security policy](SECURITY.md) · [Plan](PLAN.md)
