# AegisGraph

Threat-intelligence investigation tool: ingest indicators (IPs, domains, file hashes, CVEs, threat actors) into a
knowledge graph, then run an AI agent that triages, correlates and reports on them. The dashboard keeps **observed
graph data** visibly separate from **AI-generated conclusions**.

> Status: working prototype. Read [Limitations](#limitations) before relying on it. All bundled sample data is synthetic.

## At a glance

**Problem:** an LLM asked "is this IOC malicious?" will answer confidently from thin evidence. AegisGraph makes the evidence, the verdict and the AI narrative three separate, auditable things.

```mermaid
flowchart LR
    A[IOC Ingest] --> B[Dedupe / Freshness]
    B --> C[(PostgreSQL + pgvector RAG)]
    C --> D[Deterministic Risk Engine]
    D --> E[LangGraph Synthesis]
```

### Key AI Engineering decisions

| Decision | Why |
|---|---|
| One database: PostgreSQL + pgvector | Vectors, users, audit log and runs share transactions; no second service to sync |
| Evidence dedupe, freshness label, 60-item prompt cap | Identical claims count once, stale intel is flagged, prompt size and cost are bounded and the truncation is reported |
| Deterministic risk anchor (`risk-v1`) | The verdict comes from rules over evidence; the LLM only explains it, and a contradicting narrative is flagged |
| Token rotation and expiry | Per-user bearer tokens are hashed, expire, and rotate atomically (old token dies as the new one is issued) |

New to the code? See [docs/STUDY_GUIDE.md](docs/STUDY_GUIDE.md).

## Architecture

```
frontend (React + TS + Vite)  --/api-->  FastAPI (backend/app/main.py, api/routers/)
                                            |  middleware: request id, size limit, rate limit, per-user token / API-key auth
        ingest/submission.py  (URL, domain, IP, email, hash, CVE, actor; SSRF classification)
                 |
        agents/graph.py   LangGraph fixed workflow: features -> threat intel -> RAG -> bounded AI narrative -> risk
          |-- features/   static evidence          |-- intel/  URLhaus, AbuseIPDB (cached, guarded)
          |-- rag/        pgvector retrieval        `-- evidence.py  dedupe, provenance, freshness, 60-item prompt cap
          `-- risk-v1     deterministic risk engine (the verdict never comes from the LLM)
                 |
        PostgreSQL 16 + pgvector: users/tokens, investigations, proposals (approval), audit_log (append-only), knowledge, intel cache
        graph/store.py (networkx, in memory) -> graph/persistence.py SqliteGraphDB (aegis.db): the older indicator graph
```


- **Ingest:** `models.py` defines the indicator models (normalization + size limits); `ingest/parser.py` validates a feed record by record.
- **Graph:** `GraphStore` keeps nodes keyed by `(type, value)` and typed relationships (only `ALLOWED_RELATIONS` are accepted). It is the in-memory working copy used for all queries.
- **Persistence and ownership:** `SqliteGraphDB` (stdlib `sqlite3`, no new dependency) stores nodes and edges, each row tagged with its **owner**. Every new node/edge is written to SQLite *before* it is added in memory. `GraphRegistry` keeps one in-memory `GraphStore` per owner, rebuilt from that owner's rows the first time the owner is used. A personal token owns its user's graph; callers without an identity (a legacy shared key, or authentication switched off) share one `shared` graph. See "Graph ownership" below.
- **Agents:** `run_agent` is a small tool-using loop over an `LLMClient`. Only registered tools run, arguments are validated, tool failures go back to the model as error results, and iterations are capped.
- **Workflows:** observed facts and numbered evidence (`E1`, `E2`, ...) are built in code from the graph. The model only writes the assessment, and its evidence citations are checked against the real ids. Failures are listed under `gaps`; the observed data is still returned.
- **API:** thin FastAPI layer with request validation, consistent `{"detail": ...}` errors, structured logs, API-key auth, rate limiting, optional CORS.
- **Frontend:** dashboard, investigation form and report, interactive graph (hand-written SVG force layout), history.

### Why SQLite

Options considered: a JSON snapshot file (rewrites everything on each change, no crash safety), SQLite, and a server database or graph database (Postgres, Neo4j: a service to run plus a new dependency, and the queries would have to move out of networkx). SQLite is in the standard library, gives atomic durable writes (WAL mode), and slots in under the existing `GraphStore` without changing any query code. The graph still has to fit in memory.

## Investigation agent workflow (Analyze, Proposals, History)

Sign in with a **per-user token** (a shared API key cannot use these features: it has no identity and gets 403).

1. **Analyze** tab: submit a URL, domain, IP, email, file hash, CVE ID or `actor:NAME` (see "Submission kinds"). `POST /api/submissions` runs the fixed investigation agent
   synchronously: parse and classify, measurable features, threat-intel lookups (URLhaus, AbuseIPDB), knowledge
   retrieval, a deterministic risk verdict, an optional AI narrative. The page shows the server's verdict, level, score,
   confidence, the score contributions, sources that were not checked, evidence grouped by kind (reference knowledge and
   AI text are labelled *not factual evidence*), the narrative and the recorded gaps. The frontend never computes a verdict,
   and the wording is "reported by ..."; there is no "safe" verdict.
2. **Proposals** tab: a `reported_malicious` verdict stores a draft *block recommendation*. The owner approves or rejects it
   (optional note, 500 characters, confirmation step) and can download the investigation's JSON export.
   **A decision is only recorded: nothing is blocked, sent or changed, and it is owner approval, not four-eyes approval.**
3. **History** tab: your saved investigations with status and verdict. Agent runs open in **Analyze**, older ones in
   **Investigate**. Agent runs need PostgreSQL; without it `POST /api/submissions` answers 503.

The legacy **Investigate** and **Graph** workflows (`POST /api/investigate`, the in-memory graph) are unchanged.

## Setup and run (local)

Requirements: Python 3.11+ and a current Node.js (developed and tested with Python 3.11.9 and Node 26).

```bash
# backend  ->  http://127.0.0.1:8000  (interactive docs at /docs)
cd backend
pip install -r requirements.txt   # runtime only; tests also need requirements-dev.txt
cp .env.example .env            # optional; see Configuration
# agent features also need PostgreSQL with pgvector: set AEGIS_POSTGRES_URL, then
python -m app.db.migrate && python -m app.rag.ingest ingest   # schema, then the knowledge corpus (optional)
export ANTHROPIC_API_KEY=...    # optional, needed for AI assessments (see Limitations)
uvicorn app.main:app

# frontend  ->  http://localhost:5173  (proxies /api to :8000)
cd frontend
npm install
npm run dev
```

The graph is saved to `backend/aegis.db` (relative to where you start the backend) and reloaded on the next start.
Without `ANTHROPIC_API_KEY` everything works except the AI step, which is reported as unavailable in each report's `gaps`.
The graph starts empty: use **Load demo data** in the UI (synthetic samples) or `POST /api/ingest`.

### Protecting the API

Authentication is **off** until you set `AEGIS_API_KEYS` (a shared key) or `AEGIS_POSTGRES_URL` (per-user tokens, see below). The backend logs a warning at startup while it is off.

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"   # generate a key
export AEGIS_API_KEYS=<key>                                    # backend
export AEGIS_API_KEY=<key>                                     # frontend dev server only (no VITE_ prefix)
```

Clients send `Authorization: Bearer <key or token>`. The Vite dev/preview proxy adds the shared key from `AEGIS_API_KEY` (shell or `frontend/.env.local`) only when the browser sent no token, so the key is never bundled into browser code. With `AEGIS_ENV=prod` the backend refuses to start with neither `AEGIS_API_KEYS` nor `AEGIS_POSTGRES_URL`.

### User accounts and per-user tokens

With `AEGIS_POSTGRES_URL` set, authentication is always on and every user has their own tokens. Only the SHA-256 of a
token is stored, so a token cannot be recovered: it is shown once, when it is issued.

```bash
export AEGIS_POSTGRES_URL=postgresql://user:password@localhost:5432/aegis
python -m app.db.migrate                       # create/upgrade the schema (safe to repeat)
python -m app.db.users add alice --label laptop   # prints alice's token once (expires after AEGIS_TOKEN_TTL_DAYS); run again for a second token
python -m app.db.users add alice --ttl-days 7     # a shorter-lived token (0 = never expires)
python -m app.db.users admin alice [--off]       # grant / withdraw the admin role (effective at once)
python -m app.db.users list
python -m app.db.users disable alice           # all of alice's tokens stop working immediately
python -m app.db.users tokens alice            # token ids, labels, state (never the token values)
python -m app.db.users revoke <token-id>        # stop one token; the user's other tokens keep working
# A user can do the same over the API: GET /api/tokens, DELETE /api/tokens/<id> (own tokens only).
# Users are disabled, never deleted: the database refuses to delete a user who still owns tokens or history.
```

**Token lifecycle.**

| Step | How | Effect |
|---|---|---|
| Create | `python -m app.db.users add <name>` (operator) | The raw token is printed once; only its SHA-256 is stored. It expires `AEGIS_TOKEN_TTL_DAYS` (default 90, `0` = never) after creation, or `--ttl-days` if given. |
| Expire | automatic | An expired token is answered `401` like an unknown one. Tokens created before this feature have no expiry until they are rotated or revoked. |
| Rotate | `POST /api/tokens/rotate` with the token to replace | Returns a new token (same label, fresh expiry) once; the presented token is revoked in the same transaction, other tokens of the user are untouched. A shared key gets `403`; a revoked or expired token `401`. |
| Revoke | `DELETE /api/tokens/<id>`, or `python -m app.db.users revoke <id>` | One token stops working at once. |
| Sign out | `DELETE /api/tokens/current` (the UI's **Sign out** calls it) | Revokes the token the request carried, on the server; the UI then forgets it. |

Rotation, revocation and issue are written to the audit log by token id, never by token value.

### Investigation runs: idempotency, status, recovery

`POST /api/submissions` stays **synchronous**: one request runs the agent (about a minute, bounded by its own tool, turn and
time budgets) and returns the report, and a busy server answers `503` rather than queueing. That is still the right
shape here (one process, a handful of concurrent runs, no worker infrastructure to operate); the failure it used to have,
a lost response leaving the caller unsure whether to resubmit, is covered by the three features below. A queue would
change the API and add a service, so it was not justified.

- **Idempotency.** Send `Idempotency-Key: <8-128 chars of A-Z a-z 0-9 . _ : ->` (the UI does this, one key per target until it succeeds).
  A repeat with the same key returns the finished report (same `run_id`), or `409` with `Retry-After` while the first run is
  still going. The same key with a different target is `422`. A run that failed releases its key, so a retry runs again.
  Keys are per user. Without the header every request is a new run, as before.
- **Status.** `GET /api/runs/<run_id>` returns `status` (`pending`, `completed`, `failed`), `workflow`, `target`, timestamps and
  `stale` (still pending past the timeout). It is owner-only: someone else's run is `404`, a shared key `403`.
- **Stale runs.** A run pending longer than `AEGIS_RUN_STALE_MINUTES` (default 60, minimum 5; keep it well above the agent's time
  budget) was lost with its process. It is marked failed (audited as `agent.recover`) at startup, every
  `AEGIS_RUN_RECOVERY_INTERVAL_S` seconds (default 300, `0` = startup only), and when a request reuses its key.
- **Error ids.** Every JSON error carries `request_id` (also the `X-Request-ID` header, and in the server log). A failed run's
  `500` also names the run, `Investigation failed (run <id>)`; the cause stays in the server log. The UI appends `(request <id>)`.

**Admin role.** `POST /api/ingest` (feeding the graph) needs a user with the admin role: `403` for other user tokens.
Reads stay open to every user. Callers without an identity (a legacy shared key, or authentication off) keep their
existing access to the shared graph. The role is granted only by an operator with `python -m app.db.users admin <name>`;
an admin still reaches only their own graph. The knowledge-corpus commands (`python -m app.rag.ingest`) are
operator-only CLI (they need database credentials); there is no corpus HTTP endpoint to protect.

- The UI asks for the token when the API answers 401 and keeps it in `sessionStorage` (gone when the tab closes). **Sign out** forgets it.
- `POST /api/investigate` with a user token stores each report for that user (response field `saved_ids`). If storing fails, the
  analysis is still returned with `saved_ids: []` and the failure is logged.
- `GET /api/investigations` (summaries, newest first, `?limit=1-100`) and `GET /api/investigations/{id}` return **only the caller's own**
  investigations. Someone else's id gets the same 404 as an unknown id.
- A legacy shared key still authenticates the other endpoints, but it has no identity: it cannot read history, its investigations are not stored, and it works only on the **shared graph** (see "Graph ownership").
- Each stored investigation writes an `audit_log` row (append-only at the database level; see `app/db/migrations/001_init.sql`).
- Emails are never stored with their local part (`***@domain` only).

## Run with Docker

> **Verification status:** built and run with Docker 29.9.3 / Compose v5.7.1 on Windows 11 (WSL2 backend) on 2026-11-25. Verified: images build, both containers become healthy, UI and `/api/health` answer through nginx, the API enforces the key (401 without or with a wrong key), the proxy injects the key and overrides a client-sent one, the key is absent from the served files, the backend port is not published, data survives `docker compose restart` and `down` + `up`, and compose refuses to start without `AEGIS_API_KEY`. See [Limitations](#limitations) for what remains unverified.
>
> **Changed since that verification (per-user tokens):** compose now also runs PostgreSQL, the shared key is optional, and nginx passes the browser's own `Authorization` header through (adding the shared key only when the browser sends none). Re-checked after the change: `docker compose config`, the PostgreSQL service reaching healthy, and the rendered nginx config against a stub backend (user token passed through unchanged, with and without a shared key). **Not re-run:** the full image build and the whole stack through the browser; the paragraphs below that describe the old shared-key flow are partly superseded.

Requires Docker Engine with Compose v2. Two containers, no other services:

| Service | Image | Role |
|---|---|---|
| `backend` | `python:3.11-slim` | The API (uvicorn, one worker). SQLite lives in the `aegis-data` volume at `/data`. Not published to the host |
| `frontend` | `nginx:1.28-alpine` | Serves the built UI on port 80 and proxies `/api` to the backend, adding the API key itself |

```bash
cp .env.example .env
# edit .env: set POSTGRES_PASSWORD (hex, e.g. python -c "import secrets; print(secrets.token_hex(24))")
# leave AEGIS_API_KEY empty to require per-user tokens
# optional: set ANTHROPIC_API_KEY to enable AI assessments
docker compose up --build
```

Open http://localhost:8080. Compose refuses to start if `POSTGRES_PASSWORD` is unset. Create the schema and your first user:
`docker compose exec backend python -m app.db.migrate` then `docker compose exec backend python -m app.db.users add <name>`, and paste the printed token into the UI. The frontend container starts only after the backend reports healthy (`docker compose ps` shows health; `docker compose logs -f backend` shows the JSON request log).

**Demo:** the graph starts empty. Click **Load demo data** (synthetic sample indicators), then **Investigate** `login-update.demo.test`, open the **Graph** tab and select nodes, and look at **History**. Without `ANTHROPIC_API_KEY` the report shows the observed graph evidence and says the AI assessment is unavailable.

**How credentials are handled:** the browser sends its own per-user token and nginx forwards it unchanged. If you set `AEGIS_API_KEY`, it is passed to the backend (as `AEGIS_API_KEYS`) and nginx adds it as `Authorization: Bearer <key>` for browsers that send no token; it is never part of the built JavaScript or HTML. **A shared key means anyone who can reach the UI port has that key's access** (without an identity); leave it unset to require tokens. By default the port is bound to `127.0.0.1` only; set `AEGIS_BIND=0.0.0.0` only behind your own authentication and TLS.

**Data:** the graph persists in the `aegis-data` volume. `docker compose down` keeps it; `docker compose down -v` deletes it.

| `.env` variable | Default | Meaning |
|---|---|---|
| `POSTGRES_PASSWORD` | *(required)* | Password of the bundled PostgreSQL service (user tokens, investigations, audit log) |
| `AEGIS_API_KEY` | *(empty)* | Optional legacy shared key (see below); empty = per-user tokens only |
| `ANTHROPIC_API_KEY` | *(empty)* | Enables AI assessments and the agent's narrative; passed to the backend only. Empty = the narrative is skipped and recorded as a gap |
| `AEGIS_PORT` / `AEGIS_BIND` | `8080` / `127.0.0.1` | Host port and interface for the UI |
| `AEGIS_ENV` | `prod` | Environment label; `prod` makes the backend require a key |
| `AEGIS_LOG_LEVEL`, `AEGIS_ANTHROPIC_MODEL`, `AEGIS_RATE_LIMIT_PER_MINUTE`, `AEGIS_AI_RATE_LIMIT_PER_MINUTE`, `AEGIS_AGENT_MAX_CONCURRENT`, `AEGIS_URLHAUS_KEY`, `AEGIS_ABUSEIPDB_KEY` | as in Configuration | Passed through to the backend |

The frontend sends a strict Content-Security-Policy (`default-src 'self'`, no inline scripts or styles), `nosniff` and `no-referrer`, limits request bodies to 1 MB and allows investigations up to 5 minutes.

## Configuration

Backend settings come from environment variables or `backend/.env` (never commit `.env`).

| Variable | Default | Meaning |
|---|---|---|
| `AEGIS_ENV` | `dev` | Environment label shown by `/api/health`; `prod` requires `AEGIS_API_KEYS` |
| `AEGIS_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR` |
| `AEGIS_DATABASE_PATH` | `aegis.db` | SQLite file for the graph. Empty = memory only (nothing persisted) |
| `AEGIS_API_KEYS` | *(empty)* | Comma-separated bearer keys, each at least 16 characters (several allow rotation). Empty = auth off |
| `AEGIS_RATE_LIMIT_PER_MINUTE` | `120` | All `/api` requests per client IP, checked before authentication (0 = off) |
| `AEGIS_AI_RATE_LIMIT_PER_MINUTE` | `10` | `POST /api/investigate` and `POST /api/submissions` share this budget, per user token or API key (per IP if auth is off) (0 = off) |
| `AEGIS_AGENT_MAX_CONCURRENT` | `2` | Agent runs at once per process; more answer 503 with `Retry-After` (not queued) |
| `AEGIS_POSTGRES_URL` | *(empty)* | PostgreSQL (pgvector) for tokens, investigations, proposals, audit and the knowledge corpus. Required for the agent features |
| `AEGIS_ANTHROPIC_MODEL` | `claude-opus-5-5` | Model used for assessments |
| `AEGIS_ANTHROPIC_MAX_TOKENS` | `16000` | Max tokens per model turn |
| `AEGIS_CORS_ORIGINS` | *(empty)* | Comma-separated explicit origins (`https://app.example.com`). Empty = CORS off. `*` is rejected |
| `AEGIS_MAX_BODY_BYTES` | `1000000` | Max request size, checked from `Content-Length` |
| `AEGIS_URLHAUS_KEY` | *(empty)* | abuse.ch Auth-Key for URLhaus lookups (free, https://auth.abuse.ch/). Empty = URLhaus reports `unavailable` |
| `AEGIS_ABUSEIPDB_KEY` | *(empty)* | AbuseIPDB API key for IP lookups (free tier). Empty = AbuseIPDB reports `unavailable` |
| `AEGIS_INTEL_CACHE_TTL_S` | `3600` | How long a provider answer is reused (memory and PostgreSQL). 0 = no caching |
| `AEGIS_INTEL_MOCK_URL` | *(empty)* | `http://127.0.0.1:PORT` of the local mock provider server. Development only; refused when `AEGIS_ENV=prod` |
| `ANTHROPIC_API_KEY` | - | Read directly by the Anthropic SDK; never logged or returned by the API |

Invalid values (a malformed CORS origin, a short API key) stop the app at startup. API keys are held as secrets and never appear in logs or settings dumps.

### External data sharing (threat-intelligence providers)

`backend/app/intel/` can ask two third-party services about an indicator. The investigation agent calls it (`POST /api/submissions`). Each provider is off until you set its key, and a provider without a key answers `unavailable`.

| Provider | Receives | Does not receive | Notes |
|---|---|---|---|
| **abuse.ch URLhaus** (`urlhaus-api.abuse.ch`) | the normalized public URL (path and query included, credentials and fragment removed), or the public domain / IPv4 address | emails, IPv6 addresses, private/internal hosts | Malware-distribution listings only. Free; Auth-Key required |
| **abuse.ch URLhaus**, file hashes (MD5, SHA-256) | the hash only (`POST /v1/payload/`) | SHA-1 hashes, CVE IDs, actor names | The payload endpoint is implemented from the provider's documentation (read 2026-12-01) and has not been run against the live service |
| **AbuseIPDB** (`api.abuseipdb.com`) | the public IP address | everything else (URLs, domains, emails, private IPs) | Free tier: 1,000 checks a day |

What this means for you:

- Whatever is sent leaves your network and is subject to those services' own terms and privacy practices. A URL's path or query can itself contain private data: do not enable a provider if that matters.
- Only public URLs, domains and IP addresses are ever sent; the check happens before any network code. Raw submissions are never forwarded, only the normalized indicator.
- The keys are read from the environment, held as secrets, sent only in a request header, and never logged or returned.
- `not_listed` means "that provider has no record", **not** "safe". A timeout, error, rate limit, missing key or unexpected response is `unavailable`, never a verdict.
- Results are cached in memory for an hour (not persisted) and each provider is limited to 30 requests a minute from this process; the provider's own daily quota still applies and returns `unavailable` when exhausted.
- All outbound traffic goes through one guarded client: fixed provider hostnames only, https with certificate checks, every resolved address must be public and the connection is pinned to the validated address (DNS rebinding), no redirects, one 5 s deadline covering DNS, connect, TLS and the whole response, and a 256 KB cap on everything read (headers included).

### Provider reliability, health and the local mock providers (phase 14a)

- **Cache.** A `listed` / `not_listed` answer is reused for `AEGIS_INTEL_CACHE_TTL_S` seconds (default 3600; 0 = off), in memory and in the PostgreSQL table `intel_cache` (migration 008), so it survives restarts and is shared by workers. Failures are never cached. If the table is unreachable the lookup simply goes to the provider.
- **Circuit breaker and backoff, per provider.** After consecutive failures (timeout, network or TLS error, 5xx, bad body, 401/403) the provider is not contacted for a backoff that doubles from a base up to a cap, then one probe request is let through; a success closes the circuit. A 429 from the provider opens it at once. URLhaus: opens at 3 failures, 30 s doubling to 15 min. AbuseIPDB (1,000 checks a day): opens at 2, 60 s doubling to 1 h. While open, a lookup answers `unavailable` with reason `circuit_open`, but cached answers are still served. Breaker state is per process and is lost on restart.
- **Provenance.** Every answer carries an `intel_origin` observation: `live` (the provider just answered), `cached` (our cache; the original `retrieved_at` and response hash are kept) or `mock` (the local mock server). It is an `observation`, never `verified_intel`.
- **Health in reports.** Agent reports have a `provider_health` list: per provider its mode, breaker state (`closed`, `open`, `half_open`, `unconfigured`), this run's answer origin or the reason there was none, consecutive failures, last failure and its time, last success and retry delay. Reports stored before this phase show an empty list.
- **Local mock providers** (no keys, no internet): `cd backend && python -m app.intel.mock_server 8099`, then start the backend with `AEGIS_INTEL_MOCK_URL=http://127.0.0.1:8099`. Both providers then use the mock, report `mode: mock` and never read or write the persistent cache. The setting accepts only `http://127.0.0.1[:port]` or `localhost`, and the app refuses to start with it when `AEGIS_ENV=prod`. Outcomes by indicator: URLhaus (URL or host contains) `malware`/`evil` listed, `ratelimit` 429, `servererror` 500, `malformed` bad body, `slow` 8 s (times out); AbuseIPDB by last octet: `.66` listed (score 87), `.99` 429, `.98` 500, `.97` bad body, `.96` slow; anything else not listed. A mock `listed` still scores like a real listing, so use it for demos only.
- **Fixtures.** `backend/app/intel/fixtures/*.json` are synthetic bodies in the providers' documented shapes (not recorded from the live services). The mock server and the contract tests (`tests/test_intel_reliability.py`) share them.
- **Limits.** The mock matches the documented shapes, not undocumented provider behaviour. The breaker does not read `Retry-After`. Nothing retries inside one investigation; backoff acts between lookups. The UI does not show provider health yet (it is in the report JSON). Health shows this process only.

### Submission kinds (phase 14b)

`POST /api/submissions` takes one string, `target`, and works out the kind. The value is normalized before anything is stored, and is rejected with `422` (the input is never echoed) if it is malformed.

| Kind | Write it as | Normalized to | Threat intel | Knowledge base | Features (observations) |
|---|---|---|---|---|---|
| `url`, `domain`, `ip`, `email` | as before | as before | URLhaus, AbuseIPDB (as before) | yes | host and URL measures (as before) |
| `hash` | 32, 40 or 64 hex characters (MD5, SHA-1, SHA-256), any case | lower case | **URLhaus** payload lookup for MD5 and SHA-256. **SHA-1: no provider** (URLhaus does not accept it), so it is `unavailable: unsupported_kind` | yes | `hash_algorithm`, `hash_length`, `hash_is_empty_file` |
| `cve` | `CVE-YYYY-NNNN` (4 to 7 digits, year 1999-2999), any case | upper case | **none** | yes | `cve_year`, `cve_sequence_digits` |
| `actor` | `actor:NAME` (the prefix is required: a bare name cannot be told from a host) | spaces collapsed, case kept | **none** | yes | `actor_name_length`, `actor_word_count`, `actor_has_digits` |

- **No host.** These kinds are stored with host `""` and host class `not_applicable`. Nothing is resolved or connected to for them, and no host-based features are produced. Actor names are ASCII letters, digits, spaces and `. _ ' -` (up to 64 characters).
- **Unavailable is not negative.** A kind no provider covers (CVE, actor) gets no threat-intel evidence at all, only the gap `no threat-intel provider covers this kind of indicator`, and its verdict is never `no_listing_found`. A hash URLhaus has not seen is `not_listed` (still not "safe"); an unsupported or failed lookup is `unavailable` with its reason.
- **Provenance** is unchanged: provider answers are `verified_intel` with source, version, response hash and `intel_origin` (live, cached or mock); features are `observation`; reference passages are `knowledge`. The submitted value is never sent to the model, and knowledge queries are fixed phrases per kind.
- **No block proposal** is drafted for these kinds even when URLhaus lists a hash: a proposal targets a public host.
- **Mock server:** a hash starting with `dead` is listed (synthetic fixture); any other hash is not listed.
- **The UI** accepts every kind on the Analyze tab and checks the value before sending (`frontend/src/lib/submission.ts`, mirroring the backend). The older Investigate form is unchanged.

### Evidence quality and provenance (phase 14c)

Every evidence item in an agent report keeps its **kind** (`verified_intel`, `observation`, `model_prediction`, `knowledge`,
`llm_inference`); items of different kinds are never merged, counted together or shown in one group.

- **Deduplication.** `EvidenceItem.fingerprint` is a SHA-256 of kind, name, source, version and the exact value (so `true`
  and `1` differ); times are not part of it. Repeats collapse to the first occurrence before ids (`E1`, `E2`, ...) are assigned,
  so risk scoring, the prompt, citations and proposals all see the same list. Scores are unchanged by this phase.
- **Provenance** (all optional; `null` = not recorded, never guessed): `provider`, `origin` (`live`, `cached`, `mock`,
  `local`), `retrieved_at`, `observed_at`. Providers do not report when they saw an indicator, so `observed_at` is normally
  `null`; a cached answer keeps its original `retrieved_at`.
- **Excerpts.** `excerpt` is at most 500 printable characters of the raw provider body or passage text; `excerpt_sha256` is the
  SHA-256 of the *whole* raw text (for providers it equals the `raw_sha256` fact). An excerpt without a hash, or the reverse,
  is invalid. Excerpts are untrusted text: they are never put in the model prompt.
- **Freshness.** Each item in the report has `freshness`: `fresh` (observed or retrieved within 7 days), `stale` (older) or
  `undated`. Stale verified intel adds a gap. Cached intel is judged by when it was first retrieved.
- **Prompt limit.** The model is shown at most 60 items. When there are more, the report's `evidence_summary` has
  `truncated: true` and `prompt_omitted`, a gap names the numbers, the prompt tells the model what it was not shown, and
  citations to unseen items are dropped. The report itself always lists every item.
- **`evidence_summary`** (new in `AgentReport`; absent in older stored reports): `collected`, `unique`, `duplicates_merged`,
  `malformed_dropped` (invalid entries are dropped, counted and reported as a gap), `by_kind`, `fresh`/`stale`/`undated`,
  `prompt_limit`, `prompt_omitted`, `truncated`.

The Analyze page shows these: origin and retrieval time per item, a "stale" tag, the excerpt with its hash, the duplicate and
freshness counts, and a warning when the prompt limit was hit. The `evidence` table keeps the original columns; the new fields
live in the stored report JSON.

### Data sent to the Anthropic API

Nothing is sent unless `ANTHROPIC_API_KEY` is set. Requests go through the official `anthropic` SDK
(`backend/app/agents/claude.py`, `beta.messages.create`) with the model from `AEGIS_ANTHROPIC_MODEL`, the
`server-side-fallback-2026-07-01` beta and `fallbacks="default"`. The key stays in the backend process. What each
workflow sends (read from `agents/graph.py`, `agents/investigate.py` and `agents/loop.py`):

| Workflow | Sent in the request | Not sent |
|---|---|---|
| **Agent**, `POST /api/submissions` (one request per model turn, at most 4 turns) | A fixed system prompt; one JSON message with the indicator's **kind, host class and flags** (not its value); the full risk assessment (score, level, verdict, confidence, summary, contributions, unchecked sources); up to 60 evidence items (id, kind, name, value, source, version); and the list of gaps. Evidence includes measured features (lengths, counts, entropy, flags and, for a non-IP host, its **last label** such as the top-level domain), what URLhaus and AbuseIPDB reported (listed flag, URLhaus status/threat text and blacklist names cut to 64 characters, AbuseIPDB score and report count, a response hash, a timestamp), unavailability reasons, and public corpus passages. If the model calls `search_knowledge`, the returned corpus passages (public documents) are sent back in the next turn | The submitted URL, domain, IP address or email (the target value is never put in the prompt), the user's name or token, API keys, the audit log |
| **Legacy**, `POST /api/investigate` (up to 6 turns) | A fixed system prompt, a one-line task, and the **observed graph data as JSON**: the indicator id (for example `ip:203.0.113.7`), the node's stored attributes, related indicators within `max_hops` (type, value, hops) and the relationships among them. If the model calls `get_neighbors` or `find_path`, the graph results are sent back. **This includes the indicator values in your graph** | User identity, tokens, keys |

The reply is parsed as JSON; the agent ignores any verdict or action the model adds. This section describes what the
code sends; it does not describe how Anthropic stores or uses data, which is governed by Anthropic's own terms and
your account settings, and has not been reviewed here. Do not set `ANTHROPIC_API_KEY` if your indicators or graph data
may not leave your network. A live request has never been made against the real API (see Limitations).

## Alternative LLM provider: NVIDIA NIM

Set `AEGIS_LLM_PROVIDER=nvidia` and `AEGIS_NVIDIA_API_KEY` (optional `AEGIS_NVIDIA_MODEL`, default `nvidia/nemotron-3.5-super-vl-120b-a12b`) to use NVIDIA NIM's OpenAI-compatible API instead of Anthropic (`app/agents/nvidia.py`; 4000 max output tokens, 60s timeout, reasoning disabled). Unit-tested with `httpx.MockTransport` (`tests/test_nvidia.py`).

**Live smoke check, 2026-12-04:** one real call with a single `lookup` tool, model `nvidia/nemotron-3.5-super-vl-120b-a12b`: `stop_reason=tool_use`, tool call `lookup {'ip': '1.1.1.1'}`. This verifies auth, the request shape and tool-call parsing only. A full investigation was not run in that check; see the next section.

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

## Knowledge retrieval (RAG)

`backend/app/rag/` retrieves passages from a small, hash-pinned corpus of published security documents. The investigation agent uses it (`POST /api/submissions`): the query is built from fixed phrases, never from the submitted target, and a missing corpus, embedder or database is recorded as a gap in the report, not a crash. The first query downloads the embedding model (about 67 MB).

**Corpus** (`backend/knowledge/manifest.json`; files in `backend/knowledge/files/`, each verified against its SHA-256 before use):

| Document | Publisher | Licence as recorded (verified 2026-11-28) |
|---|---|---|
| MITRE ATT&CK, 17 phishing, user-execution and domain techniques (Enterprise v20.1) | The MITRE Corporation | ATT&CK Terms of Use: royalty-free licence for research, development and commercial use; the copyright notice is stored with the document |
| RFC 7208 (SPF), RFC 7489 (DMARC), RFC 6376 (DKIM) | IETF / RFC Editor | IETF Trust Legal Provisions: unmodified copies may be distributed; passages are verbatim excerpts used for internal retrieval |

Left out on purpose: the CISA phishing pages (their reuse terms could not be verified from the site) and Unicode UTS #39 (a Technical Report: the Unicode Terms of Use allow copies only for internal use, not public distribution). Add them to the manifest only after you have checked their terms. PDFs are not supported.

**How it works.** `python -m app.rag.ingest verify` checks the manifest and hashes (no database, no model). `ingest` parses (HTML, Markdown, text, RFC text, STIX JSON), splits into 250-word chunks with 40 words of overlap, embeds them locally with `BAAI/bge-small-en-v1.5` through `fastembed` (ONNX; no API key; the first run downloads the model, about 67 MB, into fastembed's cache, `FASTEMBED_CACHE_PATH` to move it) and stores them in PostgreSQL with pgvector (migration 004). It is idempotent and the application database role can only read the tables. `search "text"` prints the nearest passages with their scores.

**Evidence rules.** A retrieved passage is `knowledge` evidence (chunk id, document id, content hash), carrying its document, publisher, licence and URL. It is reference text, never `verified_intel` and never `model_prediction`, and says nothing about any specific indicator. Queries come from fixed phrases (`query_for`: the kind and flags of a submission), never from the submitted URL, domain, IP or email. Results below the score threshold (0.70) are dropped, so an off-topic query returns nothing rather than the nearest text.

**Run it.** The compose file now uses the `pgvector/pgvector:pg16` image (Debian-based) instead of `postgres:16-alpine`. A data volume created by the alpine image may use different text-sorting rules (musl against glibc): before switching an existing PostgreSQL volume, take a `pg_dump` backup and restore into a fresh volume or run `REINDEX DATABASE`; do not delete the old volume until you have checked the restore. A fresh volume needs nothing. Apply the schema with `python -m app.db.migrate` (it needs pgvector), then `python -m app.rag.ingest ingest`.

## Risk assessment (`app/risk`, rules `risk-v1`)

A pure function turns evidence into a verdict, a level and a per-evidence score breakdown. The LLM never calculates or
changes it; it only receives the result and a narrative that contradicts it is discarded.

| Rule | Evidence (`verified_intel` only) | Points |
|---|---|---|
| R1 | URLhaus lists the indicator | 70 |
| R2 / R3 / R4 | AbuseIPDB score 75+ / 25-74 / 1-24 | 70 / 35 / 10 |
| R5 | two or more providers list it | +15 (score caps at 100) |

Score 70+ is `reported_malicious` (high), 25-69 `suspicious` (medium), a lower listing is `unknown` (low). All providers
answering "not listed" is `no_listing_found`, never "safe": there is no safe verdict. A provider that is unavailable,
skipped, malformed or without a rule is listed under `not_checked`, adds no points, and blocks `no_listing_found`; it never
cancels another provider's listing. Features, knowledge passages, predictions and the narrative score 0.

**These values are an interim policy, not measured against data. The score is not a probability.**
`reported_malicious` means the named providers report it, not that it is proven malicious. Only that verdict drafts a
block proposal (a draft; nothing is blocked).

## Graph ownership (phase 13a)

Each user has their own graph. `POST /api/ingest`, `GET /api/graph`, `GET /api/indicators/{id}` and the graph used by
`POST /api/investigate` all work on the graph of whoever the request is authenticated as: a personal token reaches only
its own user's graph, and one user can neither read, extend nor link to another's (the same indicator is simply a
separate node for each). The API paths and schemas did not change.

Callers **without a personal identity** (a legacy shared API key, or authentication switched off for local development)
share one graph, called `shared`: exactly the single graph everyone used before. It is not an admin view: it cannot read
any user's graph, and no personal token can read it. For real isolation, set no shared key.

**Upgrading an existing database** (`AEGIS_DATABASE_PATH`, schema v1 to v2). On first start the file is copied to
`<file>.v1.bak` (never overwriting an earlier backup), then every existing node and relationship is moved to the
`shared` owner in one transaction. Nothing is lost and nothing is shown to any user: your old graph stays visible only
to shared-key or unauthenticated callers. To give it to a user, an operator runs (needs shell access, the SQLite file
and PostgreSQL, no API and no admin role):

```bash
python -m app.graph.claim --list      # node count per owner
python -m app.graph.claim alice       # move the shared graph into alice's graph (merging), audited as graph.claim
```

then restarts the backend (graphs are cached in memory). Rollback: stop, restore `<file>.v1.bak`, start the previous
version (it refuses a v2 file, so it cannot damage one). At startup, if per-user tokens are enabled and the shared graph
holds data, an info line says so.

## Proposals and approval (phase 10)

When an investigation's computed verdict is `reported_malicious`, the agent stores a **draft** `block_recommendation` and
finishes (evidence, report, drafts and audit rows in one transaction). Drafts stay open until their owner decides; they
do not expire. The investigation's **owner approves or rejects their own proposals: this is not four-eyes approval.**
Each decision is final, one per proposal, and is audited together with the change (`proposal.create/approve/reject`,
`export.create`; notes are stored but only their length and hash go to the audit log). PostgreSQL enforces the same
rules (migration 005): owner linkage, `reported_malicious` only, immutable decisions, active reviewer. **Approval never
executes anything**: there is no connector that blocks, reports or shares; the export is a file for a human to apply.
Investigations stuck `pending` for over an hour (a crash) are marked `failed` at startup and audited (`agent.recover`);
interrupted LLM runs are not resumed, a rerun is a new investigation. JSON export only (no PDF).

## API

All endpoints except `/api/health` need `Authorization: Bearer <key>` when keys are configured (401 otherwise; 429 with `Retry-After` when rate limited).

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | Status, app name, environment (always public) |
| `POST /api/ingest` | `{indicators: [...], relationships?: [{source, relation, target}]}`; per-item results, bad items reported by index. Max 1000 of each |
| `POST /api/investigate` | `{workflow: triage\|correlate\|report, indicators: ["ip:1.2.3.4", ...], max_hops?}`; 1-20 ids. This is the AI endpoint and has its own rate limit |
| `GET /api/indicators/{type}:{value}` | One indicator and its relationships (404 if absent) |
| `GET /api/graph` | Whole graph (nodes and edges) |
| `GET /api/health/ready` | Readiness: 503 while a configured PostgreSQL is unreachable (needs auth) |
| `POST /api/submissions` | `{target}` (a URL, domain, IP, email, MD5/SHA-1/SHA-256 hash, CVE ID or `actor:NAME`; max 2048 characters; malformed input is `422` and is never echoed). Runs the investigation agent synchronously (up to about a minute) and returns the stored report: risk, evidence, narrative, draft proposals, gaps. User token only (403 for a shared key); 422 invalid target; 429 AI rate limit; 503 when the concurrent-run cap is reached or PostgreSQL is unavailable |
| `GET /api/investigations` | Your saved investigations (summaries with `workflow`, `status`, `verdict`); needs a user token and PostgreSQL |
| `GET /api/investigations/{id}` | One saved investigation with its report; 404 if absent or not yours |
| `GET /api/proposals`, `GET /api/proposals/{id}` | Your own proposals (`?status=draft\|approved\|rejected`); 404 if absent or not yours |
| `POST /api/proposals/{id}/decision` | `{decision: approved\|rejected, note?}` (note max 500). Owner only, final: 409 if already decided, 422 if not eligible. **Records a decision only; nothing is blocked or sent** |
| `GET /api/investigations/{id}/export` | JSON attachment: report, proposals and decisions, approved actions for a human to apply, audit excerpt, `content_sha256`; max 2 MB |

Indicator ids look like `ip:203.0.113.7`, `domain:evil.test`, `hash:<hex>`, `cve:CVE-2021-44228`, `actor:Name`.
Errors are always `{"detail": ...}`; 422 responses never echo the submitted input.

## Security notes

- API keys are compared in constant time, never stored or logged (rate limiting keeps only a short hash), and unauthenticated requests are rejected before their body is parsed. User tokens (256 random bits) are looked up by SHA-256 and never stored, logged or returned; a database outage during login answers 503, not 401.
- Failed authentication counts against the per-IP limit, which bounds key guessing.
- Tracebacks and secrets are never returned to clients; unexpected errors give a generic 500 and are logged with a request id (`X-Request-ID`, server-generated).
- Logs are one JSON object per line on stdout: method, path (no query string or body), status, duration, request id.
- Inputs are length-bounded and validated; indicator text from feeds is treated as untrusted data in prompts.
- CORS is off unless origins are configured; credentials are never allowed. Responses carry `nosniff`, `no-referrer` and `no-store` (API) headers.
- The React UI renders all API text as text (no `dangerouslySetInnerHTML`).

## Tests and checks

```bash
python scripts/check.py     # everything CI runs; starts and removes a disposable pgvector container (needs Docker)
                            # flags: --backend-only, --frontend-only, --keep-db   (also: make check)

# or by hand
cd backend  && pip install -r requirements-dev.txt && ruff check . && python -m pytest -q --cov=app
cd frontend && npm run typecheck && npm test && npm run build
```

GitHub Actions (`.github/workflows/ci.yml`) runs the same steps on every push and pull request (two runs so far, both on push 2026-12-04: failure at `f01f05d`, success at `e00bdc2`, per the public Actions API checked 2026-12-05): ruff, the backend suite
against a pgvector service container with a coverage report (uploaded as the `backend-coverage` artifact), and the
frontend typecheck, tests and build. There is no coverage threshold yet. `ruff` is pinned in `requirements-dev.txt`
because its default rule set changes between versions. The CI run history is under Limitations.

### Test counts

Measured 2026-12-05 on one Windows machine, with no PostgreSQL or Docker available. Static counts and runner totals are different numbers:

| Suite | Static count | Runner total | Notes |
|---|---|---|---|
| Backend (`pytest`) | 485 `def test_` | 758 passed, 1 failed, 187 skipped (946 collected) | parametrization expands one function into many cases; 186 skips need `AEGIS_TEST_POSTGRES_URL` (a disposable `*_test` pgvector database: the DB, token, history, proposals, RAG-store and agent-persistence tests) and 1 needs `AEGIS_TEST_REAL_EMBEDDINGS=1` |
| Frontend (`vitest`) | 82 `it(`/`test(` | 134 passed (10 files) | 10 `.each` blocks expand to more cases |

The 1 failure, `tests/test_openapi_contract.py::test_openapi_schema_matches_the_contract`, is a contract-drift check: with the installed FastAPI 0.165.0 the `GET /api/graph` response schema gains `additionalProperties: true` that the committed `backend/tests/contracts/openapi.json` lacks. It is a library-version difference, not an application change; it was not changed here. The earlier figure of 750 passed was measured on an older commit.

All LLM tests use mocked clients: no API key or network is needed. Tests for the database, tokens and history run only when `AEGIS_TEST_POSTGRES_URL` points at a **disposable** database whose name ends in `_test` (see `backend/tests/test_db_audit.py`); otherwise they are skipped.

## Limitations

- **Docker setup: verified on one host.** Verified as described in the Docker section, on one Windows/WSL2 host, including the UI served by the containers in Chrome (dashboard, investigate with valid, invalid and unknown indicators, graph, history, narrow viewport without horizontal overflow, backend-down error state and Retry recovery, no console errors apart from the expected gateway errors). With the backend stopped, nginx answers 504 after 3 s (`proxy_connect_timeout`). Not checked: Linux or macOS hosts, the empty-graph demo-data button in the container, a live AI assessment (no `ANTHROPIC_API_KEY` was set; reports show observed evidence and say the assessment is unavailable), the narrowest phone widths (the browser window would not go below 500 px), and `AEGIS_BIND=0.0.0.0`.
- **Docker deployment trade-offs.** No TLS (terminate it in front); the backend sees only the nginx container's address, so the per-IP rate limit is one shared budget for all UI users; and it must stay a single backend container.
- **Agent workflow, what was and was not checked.** The backend suite (pgvector PostgreSQL) and the frontend unit tests cover it, but with the Claude client replaced by a fake. The live Claude path of the agent (narrative, search tool, `fallbacks` beta) has **never been run against the real API**, and neither has any live URLhaus/AbuseIPDB request. The embedding model download and a real knowledge query were not exercised in the Phase 11 tests (the embedder was stubbed to fail, which is reported as a gap). The agent's concurrency cap and rate limit are per process.
- **Approval executes nothing.** Approving a proposal records who decided and when, in the database and the audit log. AegisGraph has no connector that blocks, reports or shares anything; the export is a file for a human to act on. It is a single-owner decision, not four-eyes approval.
- **Agent runs are synchronous.** The request stays open for the whole run (the UI has no cancel); a run that crashes mid-way stays `pending` until startup recovery marks it `failed` after an hour. A run's stored report has no graph data (the agent has no graph tools), so the Analyze page links to the Graph tab only when the host is already in the graph.
- **Live AI integration is unverified.** The Claude adapter has only been exercised with mocks and a fake SDK client; no real API call was ever made. The request shape (including the `server-side-fallback-2026-07-01` beta and `fallbacks="default"`), the prompts and the JSON-reply contract may need adjustment against the live API. If your account or platform rejects the fallback options, remove them in `backend/app/agents/claude.py`.
- **Persistence is a single-process SQLite file.** Every loaded owner's graph is also held in memory (loaded on first use, never evicted), so total size is bounded by RAM. Run exactly one backend process: extra workers or instances would each load their own copy and not see each other's writes. There is no encryption at rest, scheduled backup, or delete/update/retention API (the only migration is the one-time v1 to v2 upgrade described under "Graph ownership"): the graph is append-only, and clearing it means deleting the database file. Rows that fail validation on startup are skipped with a logged warning rather than stopping the app.
- **Graph and investigations are stored separately.** The graph (nodes and edges) is SQLite plus memory as before. Investigation reports are stored in PostgreSQL per user when a user token is used. There is no delete endpoint for them (export exists, see Proposals); the repository can delete, and users are disabled, not deleted: the database refuses to delete a user who still owns tokens or investigations. Reports created before this feature (and any made with the shared key) are not stored. The UI no longer keeps history in the browser. Graph owners are user ids kept as text in the SQLite file, with no foreign key to PostgreSQL: a user who is disabled keeps their graph, and nothing removes a graph.
- **Authentication:** per-user tokens (expiring, rotatable via `POST /api/tokens/rotate`, with an admin role from migration 006; no per-user quotas beyond the rate limit, no SSO, no finer roles) and optional static shared keys. Tokens are created from the command line only; there is no self-service. `/api/health`, `/docs` and `/openapi.json` are public. A browser cannot hold a token more securely than its own storage; the UI keeps it in `sessionStorage`.
- **Threat-intel providers are untested against the live services.** The request and response shapes follow the providers' published documentation (read on 2026-11-28), and every automated test uses labelled synthetic fixtures and mocked sockets: no live request has ever been made. The URLhaus host-lookup example in its own documentation spells the status field `query_staus`; this code requires `query_status` and reports `unavailable` otherwise, so a mismatch fails closed rather than guessing. DNS lookups are abandoned at the deadline, but a hung system resolver keeps its (daemon) thread until the OS gives up; at most 8 can be stuck at once, after which lookups fail immediately (see `app/intel/fetch.py`). The cache and 30/min limit are per process, and AbuseIPDB's score is turned into "listed" by a threshold of "above 0" (`LISTED_ABOVE`), with the raw numbers always included.
- **Retrieval quality is only lightly measured.** The threshold (0.70) was calibrated on 22 synthetic queries against the 429-chunk corpus: on-topic top-1 scores were 0.73-0.84, unrelated ones 0.42-0.69, so the margin is thin, and security-adjacent topics the corpus does not contain (TLS pinning, ransomware, SQL injection) score 0.62-0.69 and the "IP address as link host" query pulled an SPF passage at 0.74. Scores are not probabilities. The corpus is four documents, strong on email authentication and ATT&CK phishing techniques and absent on URL structure, WHOIS/DNS and incident-response guidance. The embedding model is the quantized ONNX build (`Qdrant/bge-small-en-v1.5-onnx-Q`) that fastembed serves, not a locally verified copy of the original weights; the Docker image does not bake it in, so the first ingest or search needs internet access.
- **Rate limits are in-memory and per process** (reset on restart). Clients are identified by the direct connection IP: behind a reverse proxy every user shares the proxy's address unless you configure proxy headers yourself. Limits count requests, not cost: one `/api/investigate` request can name up to 20 indicators, each of which may run several model calls.
- **Requests are serialized.** One lock guards all graph access (for every owner), held for the whole request, including model calls, so concurrent legacy investigations queue. Agent runs (`/api/submissions`) do not take that lock; they are capped by `AEGIS_AGENT_MAX_CONCURRENT`.
- **Body-size limit uses `Content-Length` only.** Chunked requests without that header are not capped by the app; enforce a limit at your proxy.
- **Fixed relationship vocabulary** (`ALLOWED_RELATIONS` in `backend/app/graph/store.py`).
- **CI has run on GitHub only twice.** Both on push, 2026-12-04, per the public Actions API (checked 2026-12-05): a failure at `f01f05d` and a success at `e00bdc2`. The cause of the failure was not investigated here. The 186 Postgres-gated tests run in that workflow against its pgvector service container; they were not run on this machine, and no job log was read, so their result there is not independently confirmed in this document. Local runs are in Test counts above.
- **Browser testing was manual and limited.** The main workflows (dashboard, demo ingest, investigation, unknown-indicator flow, graph select/hover/drag, history, backend-down recovery, a phone-width layout) were exercised once in Chrome 158 on Windows through the Chrome DevTools MCP tools. There is no automated end-to-end suite, and Edge, Firefox, Safari, the light theme, the API-key proxy path and a real AI assessment (which needs `ANTHROPIC_API_KEY`) were not exercised in a browser. The frontend uses very recent major versions (TypeScript 7, Vite 8, Vitest 5) resolved from npm at install time.
- **Sample data is synthetic** (documentation-reserved IPs, `.test` domains). Nothing here is live threat intelligence.
- Logging goes to stdout only; there is no rotation or aggregation.

## License and third-party notices

AegisGraph's own code is released under the [MIT License](LICENSE), copyright (c) 2026 Rahul K J. Report
vulnerabilities as described in [SECURITY.md](SECURITY.md). The MIT licence covers this repository's code, **not** the
third-party material below. [NOTICE](NOTICE) reproduces the notice that MITRE's terms require. Everything here was
checked on 2026-12-01 from installed package metadata, the corpus files and the licence pages named below. **It is not
a legal review.**

**Verified requirements**

- **MITRE ATT&CK** (`backend/knowledge/files/attack-phishing-subset.json`, a 17-technique subset of the Enterprise
  STIX data): the [Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) grant a
  non-exclusive, royalty-free licence for research, development and commercial use, provided any copy reproduces
  MITRE's copyright designation **and the licence**. The data file carries MITRE's copyright statement but not the
  licence text, so the licence and the designation are reproduced in `NOTICE`. Keep `NOTICE` with any copy of the file.
- **IETF RFCs 6376, 7208 and 7489** (`backend/knowledge/files/*.txt`): each file keeps its own copyright notice and
  legal-provisions pointer; keep them. TLP 5 (the version the manifest cites) allows copying and distributing
  unmodified documents with their legends. See the first open question below about which TLP version applies.
- **Python dependencies** (73 resolved from `requirements.txt`): mostly MIT, BSD and Apache-2.0. `psycopg`,
  `psycopg-binary` and `psycopg-pool` are **LGPL-3.0**, and `certifi`, `orjson` and `tqdm` carry **MPL-2.0**
  components. They are used unmodified as installed libraries and are not vendored or redistributed by this repository,
  so no notice obligation arises from the source alone; **if you publish container images or bundles that include
  them**, include their licence texts (and any Apache-2.0 `NOTICE` files) and keep the LGPL libraries replaceable.
- **Frontend:** `react` and `react-dom` are MIT. The unscoped top-level packages in `node_modules` are MIT, Apache-2.0,
  BSD-2/3-Clause, ISC, MPL-2.0 or BlueOak-1.0.0; scoped packages and the full transitive closure were not checked.

**Unresolved (nothing below is answered here)**

1. **Which IETF Trust Legal Provisions apply to the three RFCs.** The manifest cites TLP 5, but TLP 5 says it applies
   to IETF documents published *after* its effective date (25 March 2015), and earlier documents stay under the policy
   in effect when they were published. The files date from September 2011 (RFC 6376), April 2014 (RFC 7208) and March
   2015 (RFC 7489; the day was not checked). The applicable earlier terms for redistributing unmodified copies were
   not read. Also not re-verified: that the RFC files are byte-identical to the published texts (the manifest pins
   their SHA-256 but records no upstream hash for them).
2. **Whether the ATT&CK subset may be distributed in this reduced form** (the Terms of Use do not mention subsets;
   `NOTICE` records the reduction) and whether `manifest.json`'s `license` wording should quote the "reproduce the
   licence" condition.
3. **`py-rust-stemmers`** (a fastembed dependency) has no licence in its package metadata; confirm upstream.
4. **Embedding model:** `BAAI/bge-small-en-v1.5` is recorded in the code as MIT, but the quantized ONNX build that
   fastembed downloads at first use (`Qdrant/bge-small-en-v1.5-onnx-Q`) was not checked; it is downloaded, not
   redistributed here.
5. **Threat-intelligence and AI services:** the terms of URLhaus (abuse.ch), AbuseIPDB and Anthropic were not reviewed,
   including whether they allow storing and exporting their responses in this tool's investigation records, or
   commercial use.
6. **Docker base images** (`pgvector/pgvector`, `nginx`, `python`) were not licence-reviewed, and no licence bundle
   (for example a generated third-party notices file) is produced for dependencies.
7. **Copyright holder** is recorded as Rahul K J on the owner's confirmation; contributions from anyone else (none are
   in the Git history) would need a contribution policy.

Bundled sample data is synthetic and created for this project.
