# Study guide

## An IOC investigation, end to end

1. You submit an indicator (IP, domain, URL, email, hash, CVE or actor). It is validated and classified first; private or unsafe targets are rejected.
2. The run starts a fixed LangGraph workflow: `prepare -> features -> intel -> knowledge -> risk -> assess -> propose -> gate -> finalize`.
3. **features** computes static facts from the indicator itself (entropy, IP-as-host and so on).
4. **intel** asks URLhaus / AbuseIPDB. Results are cached, and a failing provider is recorded as a gap instead of crashing the run.
5. **knowledge** pulls matching passages from the pgvector knowledge base (RAG).
6. All of that becomes numbered evidence (`E1`, `E2`...). Identical claims are collapsed, each item gets a freshness label, and only the first 60 go into the prompt.
7. **risk** applies fixed rules to the evidence and produces the verdict and score. No LLM is involved.
8. **assess** asks the LLM to write a narrative that cites evidence ids. Invented ids are rejected, and a narrative that contradicts the verdict is flagged.
9. If the run proposes actions, it pauses at **gate** until a person approves or rejects them. Then it finalizes and writes an audit record.

## Five files to read, in order

| # | File | Why |
|---|---|---|
| 1 | `backend/app/ingest/submission.py:107` `parse_submission` | The trust boundary: what gets in |
| 2 | `backend/app/evidence.py:93` `dedupe` (and `EvidenceItem` at `:46`) | The unit everything else works on |
| 3 | `backend/app/rag/retrieve.py:60` `retrieve` | How knowledge is fetched from pgvector |
| 4 | `backend/app/risk/engine.py:123` `assess` | The deterministic verdict |
| 5 | `backend/app/agents/graph.py:291` `build_graph` | The workflow, time budget, 60-item cap (`:69`) and human gate (`:437`) |

Bonus: `backend/app/db/users.py:112` `rotate_token`.

## 60-second pitch

"AegisGraph is a threat-intel investigation tool where the AI is deliberately not in charge. Indicators come in, get validated, and enrich from threat feeds and a pgvector knowledge base, all in one Postgres. Evidence is deduplicated, freshness-labelled and capped at 60 items so prompts stay bounded. A deterministic rules engine sets the verdict; a LangGraph workflow has the LLM write a narrative that must cite real evidence ids, and any action it proposes waits for human approval. Everything is audited, tokens expire and rotate, and every LLM test runs against mocks, so CI needs no API key."

## Likely questions

1. **Why not let the LLM decide the verdict?** It is non-deterministic and can be talked into anything by retrieved text. Rules are testable, explainable and stable; the LLM adds readable context only.
2. **Why pgvector instead of a vector database?** Retrieval, users, runs and audit share one transaction boundary and one backup. At this scale a second system adds sync problems, not value.
3. **How do you stop hallucinated evidence?** Evidence ids are generated in code; citations in the narrative are checked against them and unknown ones are dropped or flagged.
4. **How do you control prompt cost and quality?** Dedupe first, label freshness, cap at 60 items, and report in the output how many were omitted, so truncation is never silent.
5. **How do you test LLM code without a key?** The LLM client is an interface; tests inject a mock that returns canned text, including bad citations and contradicting verdicts. Database tests skip unless `AEGIS_TEST_POSTGRES_URL` points at a disposable `*_test` database.
