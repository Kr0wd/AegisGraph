import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { AgentReport, CitedEvidence, EvidenceSummary } from "../api/types";
import { AgentReportView } from "../components/AgentReportView";

const SHA = "a".repeat(64);
const SUMMARY: EvidenceSummary = {
  collected: 5, unique: 3, duplicates_merged: 2, malformed_dropped: 0, by_kind: { verified_intel: 2, llm_inference: 1 },
  fresh: 1, stale: 1, undated: 1, prompt_limit: 60, prompt_omitted: 0, truncated: false,
};
const EVIDENCE: CitedEvidence[] = [
  {
    id: "E1", freshness: "stale",
    item: {
      kind: "verified_intel", name: "listed", value: true, source: "urlhaus", version: "t1", origin: "cached",
      retrieved_at: "2026-11-01T00:00:00Z", excerpt: '{"query_status":"ok"}', excerpt_sha256: SHA,
    },
  },
  { id: "E2", freshness: "fresh", item: { kind: "verified_intel", name: "threat", value: "malware", source: "urlhaus", version: "t1", origin: "live" } },
  { id: "E3", freshness: "undated", item: { kind: "llm_inference", name: "narrative_summary", value: "words", source: "aegis.agent", version: "agent-v1" } },
];

function report(over: Partial<AgentReport> = {}): AgentReport {
  return {
    run_id: "r1", status: "completed", submission: { kind: "url", target: "x" }, evidence: EVIDENCE, evidence_summary: SUMMARY,
    narrative: null, proposals: [], gaps: [], tool_calls: [],
    risk: {
      rules_version: "risk-v1", policy: "p", score: 0, level: "unknown", verdict: "unknown", confidence: "none",
      conflicting: false, summary: "s", contributions: [], not_checked: {}, considered: {},
    },
    ...over,
  };
}
const evidence = () => within(screen.getByLabelText("Evidence"));

describe("evidence quality in the report", () => {
  afterEach(cleanup);

  it("shows provenance, a stale warning and the hashed excerpt", () => {
    render(<AgentReportView report={report()} />);
    expect(evidence().getAllByText(/stale: older than 7 days/)).toHaveLength(1); // only E1
    expect(evidence().getByText(/via cached/)).toBeInTheDocument();
    expect(evidence().getByText(/retrieved 2026-11-01T00:00:00Z/)).toBeInTheDocument();
    expect(evidence().getByText(/sha256 of full source: a{64}/)).toBeInTheDocument();
    expect(evidence().getByText('{"query_status":"ok"}')).toBeInTheDocument();
  });

  it("states duplicates merged and the freshness counts", () => {
    render(<AgentReportView report={report()} />);
    expect(evidence().getByText(/3 unique of 5 collected, 2 duplicate\(s\) merged\. Freshness: 1 recent, 1 stale, 1 undated/)).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("warns, with the numbers, when evidence exceeded the prompt limit", () => {
    render(<AgentReportView report={report({ evidence_summary: { ...SUMMARY, truncated: true, prompt_omitted: 7 } })} />);
    expect(screen.getByRole("alert")).toHaveTextContent("it saw 60 items and 7 more were not shown to it");
  });

  it("keeps the kinds in separate, labelled groups", () => {
    render(<AgentReportView report={report()} />);
    const ai = document.querySelector('[data-kind="llm_inference"]') as HTMLElement;
    const intel = document.querySelector('[data-kind="verified_intel"]') as HTMLElement;
    expect(within(ai).getByText("not factual evidence")).toBeInTheDocument();
    expect(within(ai).queryByText("listed")).toBeNull();
    expect(within(intel).queryByText("narrative_summary")).toBeNull();
  });

  it("still renders a report stored before Phase 14c", () => {
    const old = report({
      evidence_summary: undefined,
      evidence: EVIDENCE.map((e) => ({ id: e.id, item: { kind: e.item.kind, name: e.item.name, value: e.item.value, source: e.item.source, version: e.item.version } })),
    });
    render(<AgentReportView report={old} />);
    expect(evidence().getByText("narrative_summary")).toBeInTheDocument();
    expect(evidence().queryByText(/stale/)).toBeNull();
    expect(evidence().queryByText(/unique of/)).toBeNull();
  });
});
