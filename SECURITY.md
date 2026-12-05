# Security policy

AegisGraph is a **working prototype** maintained by one person. It has had no external security audit or penetration
test and holds no security certification or compliance attestation. Do not expose it to untrusted networks without
your own review, authentication in front of it, and TLS.

## Supported versions

One tag exists (`v1.0.0`; the README release badge reads it). Only the latest commit on the default branch receives security fixes; the tag and older commits are not patched.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately**, not in a public issue or pull request.

- Preferred: use GitHub's private vulnerability reporting ("Security" tab, "Report a vulnerability") on the repository
  that hosts this code, if the maintainer has enabled it.
- If that option is not available, open a public issue that says only that you have a security report and asks for a
  private channel. **Do not include details, proof-of-concept code or secrets in the issue.**

No other contact address is published here. The maintainer should add one (a monitored address) before a public
release; until then the channels above are the only ones.

Helpful to include: the affected commit, the endpoint or component, what an attacker needs (an account, network
access), steps to reproduce, and the impact you observed. Please test only against your own deployment, with synthetic
data, and do not access other people's data.

## What to expect

This is a best-effort, volunteer project: there is **no service-level agreement** and no guaranteed response or fix
time. The maintainer intends to acknowledge a report, investigate, fix confirmed issues on the default branch and
credit the reporter if they wish. Reports about the limitations listed below are known and will usually be treated as
documentation or hardening requests rather than vulnerabilities.

## Security design (what the code is meant to guarantee)

Each point is covered by automated tests in this repository; none has been independently reviewed.

- Data lives in PostgreSQL 16 with the pgvector extension (users, tokens, investigations, proposals, append-only audit log, knowledge chunks, intel cache; migrations 001-008). Token expiry, rotation and the admin role come from migration 006.
- Per-user bearer tokens (256 random bits) are stored only as SHA-256 hashes; tokens and API keys are never logged. User tokens expire (`AEGIS_TOKEN_TTL_DAYS`, default 90), can be rotated (`POST /api/tokens/rotate`) and are revoked server-side on sign-out (`DELETE /api/tokens/current`). Ingestion needs the admin role, granted only by an operator CLI.
  Static shared keys are compared in constant time and carry no identity: agent, proposal and export endpoints answer
  403 to them.
- Investigations, proposals, exports and graphs are owner-scoped; another user's resource looks like a missing one
  (404). A user's graph (ingest, lookup, snapshot, legacy investigations) is readable and writable only with that
  user's token. Callers without an identity (a shared key, or no authentication) use a separate `shared` graph and
  cannot reach any user's graph.
- The audit log is append-only (database triggers block update, delete and truncate). Email local parts are never
  stored; audit inputs are hashed over the redacted form.
- Proposals are drafts. A decision is recorded by the owner on an explicit action, is final, and **executes nothing**:
  AegisGraph has no connector that blocks, reports or sends anything. PostgreSQL enforces the owner, eligibility and
  immutability rules as well.
- The language model cannot choose hosts, queries or actions, cannot change the computed verdict, and only sees
  evidence as quoted data. Threat-intel fetches are bounded and re-check the resolved address at connect time.
- Validation errors never echo the submitted input.

## Security limitations

- **Prototype status, no audit.** Treat all of the above as intent plus tests, not as assurance.
- **Unverified live integrations.** The Claude request path of the agent and live URLhaus and AbuseIPDB calls have only
  been exercised with mocks and fixtures; real-service behaviour may differ.
- **Shared keys.** If `AEGIS_API_KEY` is set, anyone who can reach the UI port has that key's access (without an
  identity), including everything in the single `shared` graph, which is where graph data written before graph
  ownership was added lives until an operator moves it to a user. Leave the key unset to require per-user tokens.
- **Tokens:** tokens expire and can be rotated (`POST /api/tokens/rotate`), and an admin role exists (migration 006); no SSO, finer roles or per-user quotas; issuing is operator-only and non-admin revocation is manual.
- **No TLS in the bundled stack.** Terminate TLS in front of it. The UI port binds to `127.0.0.1` by default.
- **Per-process state.** Rate limits and the agent concurrency cap are in memory and per process, and the backend must
  run as a single container. Behind a reverse proxy all users share one client address for the per-IP limit.
- **Request size** is limited from the `Content-Length` header only; enforce a limit at your proxy as well.
- **Data sent to third parties.** Submitted indicators go to URLhaus and AbuseIPDB when keys are set, and collected
  evidence goes to the configured LLM provider: the Anthropic API when `ANTHROPIC_API_KEY` is set, or NVIDIA NIM (`https://integrate.api.nvidia.com`) when `AEGIS_LLM_PROVIDER=nvidia` and `AEGIS_NVIDIA_API_KEY` are set. The README sections "External data sharing" and
  "Data sent to the Anthropic API" list exactly what each receives; the NVIDIA path sends the same agent prompt shape and was exercised live with synthetic data only. In particular the legacy `/api/investigate`
  workflow sends the indicator values from your graph to Anthropic, while the agent workflow does not send the
  submitted target.
- **Risk scores are an interim policy**, not measured against data, and not a probability. A `no_listing_found` or
  `unknown` result is never a statement that something is safe.
- **Dependencies** are not continuously scanned for vulnerabilities. Run your own scanner (for example `pip-audit` and
  `npm audit`) before deploying.
