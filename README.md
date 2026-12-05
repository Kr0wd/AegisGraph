<div align="center">

# AegisGraph

**A threat-intel investigation service where evidence, a deterministic verdict and the LLM narrative are three separate, auditable outputs.**

[![CI](https://img.shields.io/github/actions/workflow/status/Kr0wd/AegisGraph/ci.yml?label=CI)](https://github.com/Kr0wd/AegisGraph/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/tag/Kr0wd/AegisGraph?label=release)](https://github.com/Kr0wd/AegisGraph/tags)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

[Full Technical Reference](docs/REFERENCE.md)

</div>

> Working prototype, all bundled sample data is synthetic. The live Claude path and live URLhaus/AbuseIPDB calls have
> **never been run**. The live NVIDIA NIM path has been exercised (a tool-call smoke check and a 3-scenario run, see
> [Verified Live NVIDIA NIM Evaluation](#verified-live-nvidia-nim-evaluation)). The CI workflow has run on GitHub twice
> (one failure, one success, 2026-12-04). See [Limitations](docs/REFERENCE.md#limitations).

## System Architecture

```mermaid
flowchart LR
    C["Client<br/>React 19 + Vite"] --> N["nginx<br/>published on 127.0.0.1:8080"]
    N -->|"/api/"| A["FastAPI<br/>request id, body-size limit,<br/>token auth, rate limit"]
    subgraph W["LangGraph fixed workflow (agents/graph.py)"]
        direction LR
        P["prepare<br/>classify + SSRF check"] --> F["features"] --> I["intel<br/>URLhaus, AbuseIPDB"] --> K["knowledge<br/>RAG retrieval"] --> R["risk<br/>risk-v1 engine"] --> S["assess<br/>LLM narrative"] --> PR["propose"] --> G["gate<br/>owner approval"] --> Z["finalize"]
    end
    A --> P
    I -.-> EXT(["URLhaus / AbuseIPDB<br/>SSRF-guarded fetch"])
    K --> PG[("PostgreSQL 16 + pgvector<br/>users, tokens, investigations,<br/>proposals, audit_log, knowledge")]
    Z --> PG
    A --> GS[("GraphStore in memory<br/>persisted to SQLite")]
```

The workflow is a straight chain of nine nodes; `risk` runs before `assess`, so the verdict exists before the model writes anything. `gate` pauses for a human only when `propose` drafted a block recommendation, and approving it records a decision and nothing else.

## Core Engineering Guarantees & Invariants

| Concern | Mechanism | Verified Guarantee |
|---|---|---|
| LLM isolation | `risk-v1` rules compute the verdict; the model writes narrative only; a narrative that contradicts the verdict is discarded and recorded as a gap | Tested with mocked clients. Observed once live (NVIDIA NIM, benign-domain scenario below). Not run live with Claude |
| SSRF protection | Submissions are classified and non-public hosts rejected before any intel fetch (`ingest/submission.py`, `intel/fetch.py`) | Tested with mocked sockets. In the live NIM run the guard blocked a reserved `203.0.113.66`. Never exercised against the real URLhaus/AbuseIPDB |
| Audit log | `audit_log` is append-only at the database level (migration `001_init.sql`); token events are logged by id, never by value | Tests need PostgreSQL: not run on this machine, run in CI (one success on 2026-12-04) |
| Token handling | Per-user tokens stored as SHA-256 only, expire (default 90 days), rotate atomically (old token revoked in the same transaction) | Same: Postgres-gated tests, not run locally |
| Failed evidence source | A source that errors or times out is recorded as a gap, never treated as "safe"; a broken URLhaus status field reports `unavailable` | Covered by unit tests (for example a stubbed embedder reported as a gap). Retrieval and intel never run live |

All LLM tests use mocked clients, so no key or network is needed.

## Verified Evaluation & Benchmarks

### Verified Live NVIDIA NIM Evaluation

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

## Tech Stack & Project Layout

| Layer | Technology |
|---|---|
| Frontend | React 19, TypeScript, Vite 8, served by nginx |
| API | FastAPI (Python 3.11+), per-user token auth, in-memory rate limit |
| Agent | LangGraph fixed workflow; Claude or NVIDIA NIM adapter (mocked in tests) |
| Risk | Deterministic `risk-v1` rule engine |
| Evidence | URLhaus and AbuseIPDB (SSRF-guarded), RAG over a bundled corpus (MITRE ATT&CK subset, RFCs) |
| Storage | PostgreSQL 16 + pgvector (users, investigations, audit, knowledge); SQLite for the graph |
| Packaging | Docker Compose, `make check` / `scripts/check.py` |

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

## Quick Start & Verification Commands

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

| Area | Result | Command |
|---|---|---|
| Tests | Backend, no Postgres (2026-12-05): 758 passed, 1 failed, 187 skipped (946 collected; 485 static `def test_`). Frontend: 134 passed (82 `it(`/`test(` plus 10 `.each` blocks). Ruff clean. The 1 failure is `test_openapi_schema_matches_the_contract` (installed FastAPI 0.165.0 adds `additionalProperties: true` to `GET /api/graph`). 186 skips need `AEGIS_TEST_POSTGRES_URL`, 1 needs `AEGIS_TEST_REAL_EMBEDDINGS=1`. See [Tests and checks](docs/REFERENCE.md#tests-and-checks) | `make check` |

## Current Scope & Limitations

- Local bind by default: the UI is published on `127.0.0.1:8080`; no TLS (terminate it in front), and the backend must stay a single container.
- All bundled sample data is synthetic (documentation-reserved IPs, `.test` domains); nothing here is live threat intelligence.
- The live Claude path and live URLhaus/AbuseIPDB requests have never been run. Only the NVIDIA NIM path was exercised live (3 scenarios, a smoke-level sample).
- No PostgreSQL lane was run on this machine: the 186 Postgres-gated tests ran only in CI, which has run twice (2026-12-04), one failure and one success; the failure's cause was not investigated.
- Rate limits and the intel cache are in-memory and per process; behind nginx all UI users share one per-IP budget.
- Persistence of the graph is a single-process SQLite file held in memory; no encryption at rest, backups or retention API.
- Approving a proposal executes nothing: it records who decided and when. It is a single-owner decision, not four-eyes approval.
- Agent runs are synchronous, with no cancel in the UI; retrieval threshold 0.70 was calibrated on 22 synthetic queries and the margin is thin.
- Browser testing was manual and limited; there is no automated end-to-end suite.

More: [Full Technical Reference](docs/REFERENCE.md) (config, API, token lifecycle, Docker, limitations, licences) ·
[Study guide](docs/STUDY_GUIDE.md) · [Security policy](SECURITY.md) · [Plan](PLAN.md) · [MIT License](LICENSE)
