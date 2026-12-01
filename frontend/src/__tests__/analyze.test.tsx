import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AgentReport, GraphNode } from "../api/types";
import type { SubmissionState } from "../hooks/useSubmission";
import { Analyze } from "../pages/Analyze";

afterEach(cleanup);

const base: AgentReport = {
  run_id: "r1", status: "completed", submission: { kind: "url", target: "https://evil.test/login" },
  evidence: [], narrative: null, proposals: [], gaps: [], tool_calls: [],
  risk: {
    rules_version: "risk-v1", policy: "p", score: 0, level: "unknown", verdict: "unknown", confidence: "none",
    conflicting: false, summary: "No provider could be consulted.", contributions: [], not_checked: {}, considered: {},
  },
};
const withRisk = (r: Partial<AgentReport["risk"]>): AgentReport => ({ ...base, risk: { ...base.risk, ...r } });

function show(state: SubmissionState, nodes: GraphNode[] = [], onSubmit = vi.fn(), onViewGraph = vi.fn()) {
  render(<Analyze state={state} nodes={nodes} onSubmit={onSubmit} onViewGraph={onViewGraph} />);
  return { onSubmit, onViewGraph };
}
const done = (report: AgentReport): SubmissionState => ({ status: "done", report });

describe("Analyze states", () => {
  it("idle shows the empty message, and submits the trimmed text", async () => {
    const { onSubmit } = show({ status: "idle" });
    expect(screen.getByText("Nothing analyzed yet")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Analyze" })).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/URL, domain/), "  https://evil.test/login ");
    await userEvent.click(screen.getByRole("button", { name: "Analyze" }));
    expect(onSubmit).toHaveBeenCalledWith("https://evil.test/login");
  });

  it("loading disables the button and says what is running", () => {
    show({ status: "loading", target: "evil.test" });
    expect(screen.getByRole("status")).toHaveTextContent("Analyzing evil.test");
    expect(screen.getByRole("button", { name: "Analyzing…" })).toBeDisabled();
  });

  it.each(["A per-user API token is required for this endpoint", "Too many investigations running; retry shortly"])("error shows the backend message: %s", (message) => {
    show({ status: "error", target: "x", message });
    expect(screen.getByRole("alert")).toHaveTextContent(message);
  });

  it("an empty result says so instead of showing blank sections", () => {
    show(done(base));
    expect(screen.getByText("No evidence was collected.")).toBeInTheDocument();
    expect(screen.getByText("No rule added to the score.")).toBeInTheDocument();
    expect(screen.getByText("No source was reported as unchecked.")).toBeInTheDocument();
    expect(screen.getByText("No AI narrative for this investigation.")).toBeInTheDocument();
    expect(screen.getByText("No gaps were recorded.")).toBeInTheDocument();
  });
});

describe("Analyze verdicts", () => {
  it("shows the server's verdict, level, score, confidence, contributions and unchecked sources", () => {
    show(done(withRisk({
      verdict: "suspicious", level: "medium", score: 40, confidence: "low", conflicting: true,
      contributions: [{ rule: "listed", provider: "urlhaus", evidence_ids: ["E1"], points: 40, reason: "Listed as malware_download" }],
      not_checked: { abuseipdb: "no_key" },
    })));
    const risk = screen.getByRole("region", { name: "Risk assessment" });
    expect(within(risk).getByText("Reported suspicious")).toBeInTheDocument();
    expect(within(risk).getByText("medium")).toBeInTheDocument();
    expect(within(risk).getByText("40")).toBeInTheDocument();
    expect(within(risk).getByText("low")).toBeInTheDocument();
    expect(within(risk).getByText(/Sources disagree/)).toBeInTheDocument();
    const rows = within(screen.getByRole("region", { name: "Score contributions" })).getAllByRole("row");
    expect(rows[1]).toHaveTextContent("urlhaus");
    expect(rows[1]).toHaveTextContent("Listed as malware_download");
    expect(screen.getByText("abuseipdb")).toBeInTheDocument();
    expect(screen.getByText("no_key")).toBeInTheDocument();
  });

  it.each(["unknown", "no_listing_found"] as const)("a %s verdict never reads as safe", (verdict) => {
    show(done(withRisk({ verdict })));
    expect(document.body.textContent).not.toMatch(/\bsafe\b|benign|harmless/i);
    if (verdict === "no_listing_found") expect(screen.getByText(/not a safety verdict/)).toBeInTheDocument();
    else expect(screen.getByText("Unknown: could not be assessed")).toBeInTheDocument();
  });

  it("a reported-malicious verdict is attributed to the providers", () => {
    show(done(withRisk({ verdict: "reported_malicious", level: "high", score: 70 })));
    expect(screen.getByText("Reported malicious by threat-intel providers")).toBeInTheDocument();
  });
});

describe("Analyze evidence and narrative", () => {
  const ev = (id: string, kind: AgentReport["evidence"][0]["item"]["kind"], name: string, value: string | number | boolean) =>
    ({ id, item: { kind, name, value, source: "src", version: "v1" } });
  const report: AgentReport = {
    ...base,
    evidence: [
      ev("E1", "verified_intel", "urlhaus_status", "listed"),
      ev("E2", "observation", "host_class", "public"),
      ev("E3", "knowledge", "doc#1", "Phishing links often imitate banks."),
      ev("E4", "llm_inference", "narrative", "Looks like phishing."),
    ],
    narrative: { origin: "ai", summary: "Summary text.", rationale: "Rationale text.", cited_evidence: ["E1"] },
    gaps: ["knowledge retrieval failed: RuntimeError"],
  };

  it("groups evidence by kind and labels knowledge and AI content as not factual", () => {
    show(done(report));
    const group = (kind: string) => within(document.querySelector(`[data-kind="${kind}"]`) as HTMLElement);
    expect(group("verified_intel").getByText("urlhaus_status")).toBeInTheDocument();
    expect(group("verified_intel").queryByText("not factual evidence")).toBeNull();
    expect(group("observation").getByText("host_class")).toBeInTheDocument();
    expect(group("knowledge").getByText("Phishing links often imitate banks.")).toBeInTheDocument();
    expect(group("knowledge").getByText("not factual evidence")).toBeInTheDocument();
    expect(group("knowledge").queryByText("urlhaus_status")).toBeNull();
    expect(group("llm_inference").getByText("not factual evidence")).toBeInTheDocument();
    expect(document.querySelector('[data-kind="model_prediction"]')).toBeNull();
  });

  it("shows the AI narrative labelled as AI-generated, and the gaps", () => {
    show(done(report));
    const ai = screen.getByRole("region", { name: "AI narrative" });
    expect(within(ai).getByText("AI-generated")).toBeInTheDocument();
    expect(within(ai).getByText("Summary text.")).toBeInTheDocument();
    expect(within(ai).getByText(/cannot change the verdict/)).toBeInTheDocument();
    expect(within(screen.getByRole("region", { name: "Gaps" })).getByText("knowledge retrieval failed: RuntimeError")).toBeInTheDocument();
  });

  it("renders hostile text as text", () => {
    show(done({ ...base, evidence: [ev("E1", "knowledge", "x", "<img src=x onerror=alert(1)>")] }));
    expect(document.querySelector("img")).toBeNull();
    expect(screen.getByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
  });
});

describe("Analyze graph link", () => {
  const nodes: GraphNode[] = [{ id: "domain:evil.test", type: "domain", value: "evil.test" }];

  it("links to the graph only when the node already exists", async () => {
    const { onViewGraph } = show(done(base), nodes);
    await userEvent.click(screen.getByRole("button", { name: "View domain:evil.test in the graph" }));
    expect(onViewGraph).toHaveBeenCalledWith("domain:evil.test");
  });

  it("has no link when the graph lacks the host or the target is an email", () => {
    show(done(base), []);
    expect(screen.queryByRole("button", { name: /in the graph/ })).toBeNull();
    cleanup();
    show(done({ ...base, submission: { kind: "email", target: "***@evil.test" } }), nodes);
    expect(screen.queryByRole("button", { name: /in the graph/ })).toBeNull();
  });
});
