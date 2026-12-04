# AegisGraph v2 — Architecture and Phased Plan

Status (2026-12-04): **largely implemented through Phase 14c** (see `PLAN.md` for commits). Phase 5 (classifier) and Phase 6 (Neo4j) were not built and are out of scope. The text below is the original plan, kept for design rationale.
Goal: a user submits a URL, domain or email and gets an explainable, evidence-based investigation. Every claim is
traceable to evidence, and every piece of evidence says where it came from.

## 1. What exists vs what v2 needs

| Requested component | Today (observed in repo) | v2 |
|---|---|---|
| Validation / feature extraction | `models.py`: IP, domain, hash, CVE, actor. No URL, email or features | **New** |
| Phishing classifier | none | **New** (blocked on a real dataset, see §5) |
| Threat-intel integrations | none (only a static, synthetic sample feed) | **New** |
| RAG | none | **New** (pgvector) |
| Agent | hand-written tool loop `agents/loop.py` + Claude adapter (never run live) | **Replace** loop with LangGraph; keep adapter, evidence-citation checks and tool-registry ideas |
| Graph | networkx in memory + SQLite write-through, fixed `ALLOWED_RELATIONS` | **Replace** store with Neo4j behind the same `GraphStore` interface; keep networkx as the test double |
| Risk scoring | severity text written by triage | **New** deterministic, versioned, explained |
| History / audit | browser localStorage only; no audit log | **New** Postgres, append-only |
| Dashboard | React + TS + Vite: dashboard, investigate, graph, history | **Extend** |
| Docker | backend + frontend compose, written, partly verified | **Extend** with postgres, neo4j |

## 2. Architecture

```
React + TS ──► FastAPI ──► InvestigationService ──► LangGraph agent (fixed graph, allowlisted read-only tools)
 (nginx)        │ auth, limits,        │                    │ tools: validate · features · intel(provider) ·
                │ audit middleware     │                    │ classify · rag_search · graph_query · whois/dns(guarded)
                ▼                      ▼                    ▼
           PostgreSQL ◄───────── EvidenceStore        Neo4j (indicator graph)
  investigations, evidence,                 ▲
  audit_log, proposals, users,   pgvector (knowledge chunks)        Risk engine (pure function over evidence)
  intel cache, model registry
```

Design rules (these are the safety contract; each is tested):

1. **Evidence is typed.** Every item carries `kind` ∈ `verified_intel` (a named provider reported it; stores source, retrieval time, raw-response hash), `observation` (we measured it: lexical features, DNS), `model_prediction` (classifier output with model version and the features used), `knowledge` (RAG passage with source and chunk id), `llm_inference` (agent reasoning, never counted as a fact). The UI and report always show the kind.
2. **Predictions are never intel.** A classifier score cannot appear as "known malicious". Only `verified_intel` can raise a verdict to "reported malicious by X".
3. **Risk score is deterministic.** A versioned rules/weights config maps evidence to a score and returns the per-evidence contributions. No intel hit does not mean safe: the verdict is `unknown` with the list of sources that were not checked or failed. The LLM only writes the narrative and may cite only existing evidence ids (existing pattern, kept).
4. **No arbitrary execution.** The agent graph is fixed; tools come from a static registry, take validated Pydantic arguments and are read-only. No shell, no free-form HTTP. The submitted URL is never fetched or rendered by default. Optional network checks (DNS, WHOIS, redirect following) go through one guarded fetcher: SSRF block of private/loopback/link-local ranges, scheme allowlist, size/time caps, no cookies or JS.
5. **No automatic blocking.** v2 has no connector that blocks anything. Consequential actions (block recommendation, takedown/report, share IOC, export blocklist) are stored as `proposals` in state `pending`, need an authenticated human to approve or reject, and approval only records the decision and produces an export file for the human to apply. Both steps go to the audit log.
6. **Untrusted content is data.** Page text, WHOIS fields and feed entries reach the model only as quoted structured evidence, never as instructions; model output is schema-validated.
7. **Audit log is append-only** (DB role without UPDATE/DELETE on it): who, what, inputs hash, tools called, provider responses referenced, decisions.
8. **Privacy.** An email address is personal data: store normalized form, redact in logs, support deletion and a retention setting. Analyze the address and its domain only; no mailbox contact, no `.eml` parsing in v2.
9. **No invented numbers.** No dataset, metric or threat report ships unless it came from a real source we can name. Test fixtures are labeled synthetic and live only in tests.

## 3. Target structure (created phase by phase; no empty skeleton)

```
backend/app/
  ingest/            existing parser; + submission.py (url/domain/email normalize, defang, IDN, SSRF class)
  features/          lexical.py, domain.py            (pure, no network)
  intel/             base.py (Provider protocol, cache, rate limit), urlhaus.py, ...
  classifier/        train.py, model.py, registry (files + metadata)   (needs dataset)
  rag/               ingest.py, retrieve.py (pgvector)
  graph/             store.py (interface, existing), neo4j_store.py, memory_store.py (existing networkx)
  agents/            graph.py (LangGraph), tools.py (registry), llm.py/claude.py (existing), prompts/
  risk/              engine.py, rules.yaml (versioned)
  db/                migrations/*.sql, repo.py (plain SQL via psycopg; no ORM)
  api/               routes: submissions, investigations, evidence, proposals, audit, health
backend/tests/       per-phase tests (+ fixtures/ labeled synthetic)
frontend/src/        existing pages + Evidence panel, Approvals, Audit
data/                real datasets only when provided (not committed if licensed); samples stay synthetic
docs/                PLAN-v2.md, ARCHITECTURE notes, DATA-SOURCES.md (licenses, terms)
```

## 4. Phases

Each phase ends green (`pytest`, plus `vitest`/`tsc` for UI) and is committed on its own. Later phases never start before the earlier one passes.

| # | Phase | Deliverable | Done when |
|---|---|---|---|
| 0 | Baseline | `git init` (the folder is not a repo), run existing backend+frontend tests, record result, add postgres + neo4j to compose (not used yet) | Existing tests pass unchanged; `compose config` valid |
| 1 | Submission validation | URL/domain/email parsing, normalization, defanging (`hxxp`, `[.]`), IDN/punycode and homograph flag, length limits, SSRF classification of hosts, typed `Submission` | Table-driven tests incl. hostile inputs; no network used |
| 2 | Evidence model + static features | `Evidence` schema and kinds; lexical/domain features (length, entropy, subdomain depth, brand-token mix, TLD, IP-host, punycode) | Features reproducible; each emitted as `observation` evidence |
| 3 | Postgres persistence + audit | SQL migrations; investigations, evidence, audit_log (append-only), users + hashed tokens; replace localStorage history with API | Round-trip tests on a throwaway DB; audit rows cannot be updated |
| 4 | Threat-intel providers | Provider protocol (timeout, rate limit, cache, error → "source unavailable", raw hash); first 1–2 free providers you choose and hold keys for | Tests with recorded responses (labeled synthetic); outage test yields `unknown`, not `safe` |
| 5 | Phishing classifier | Offline training script, model file + metadata (data source, date, split) | **Blocked until you supply a real labeled dataset.** Metrics reported only from a held-out, time-split evaluation of that data |
| 6 | Neo4j graph | `Neo4jGraphStore` behind `GraphStore`; node types add url, email, registrar/ASN as needed; migration of existing nodes | Same graph test-suite runs on memory and Neo4j stores |
| 7 | RAG | pgvector ingestion + retrieval returning passages with source ids | Retrieval tests on a tiny real corpus you approve; no answer without a citation |
| 8 | LangGraph agent | Fixed investigation graph, tool allowlist, step/cost budget, checkpointing, interrupt before any proposal | Tests with a fake LLM: tool allowlist enforced, bad args rejected, budget stops runs, citations validated |
| 9 | Risk engine + report | Versioned rules, per-evidence contributions, verified/predicted/unknown sections, confidence | Property tests: intel-less input never scores "safe"; prediction alone never yields "known malicious" |
| 10 | Proposals + approvals | Proposal lifecycle, approve/reject API, export file, audit entries | Cannot reach `approved` without an authenticated approver; nothing executes |
| 11 | Dashboard | Submit form, investigation page with evidence by kind, score breakdown, graph, history from server, approvals, audit view | Vitest component tests; manual check at desktop and 390 px recorded honestly |
| 12 | Integration | Full compose, end-to-end smoke test, security pass (injection, SSRF, authz), README with real limitations | Smoke test green; limitations listed |

## 5. Decisions I need from you (these block specific phases, not the plan)

1. **Classifier data (phase 5):** which real labeled phishing/benign data may we use (e.g. a feed export you already have, or public sets such as OpenPhish/PhishTank for phishing and Tranco for benign), and are their terms OK for this use? I will not generate data.
2. **Threat-intel sources (phase 4):** which providers do you have keys for (VirusTotal, abuse.ch URLhaus, AbuseIPDB, Google Safe Browsing, ...)?
3. **Embeddings (phase 7):** Anthropic offers no embeddings model. Options: local `sentence-transformers` (heavy dependency, offline) or a hosted embeddings API. Which?
4. **Knowledge corpus (phase 7):** which documents (e.g. MITRE ATT&CK, CISA advisories, OWASP) may be indexed?
5. **Identity (phases 3, 10):** approvals need a named person. Is per-user token auth enough, or is SSO required?
6. **LLM:** keep Claude (existing adapter, never exercised live — phase 8 must verify it with a real key) or another provider?
7. **Live lookups:** may the platform make outbound DNS/WHOIS/HTTP requests, or stay offline apart from intel APIs?

## 6. Known risks

- The existing Claude adapter has only been tested with mocks; first live use may need changes.
- Neo4j replaces networkx queries: the `GraphStore` interface must stay narrow to keep this contained.
- Threat-intel APIs have rate limits and terms; caching and attribution are part of phase 4, not an afterthought.
- Without a real dataset the classifier phase cannot be completed; the rest of the system works without it (risk engine treats a missing prediction as "not evaluated").
