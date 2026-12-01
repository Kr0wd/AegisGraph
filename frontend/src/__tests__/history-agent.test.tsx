import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import type { AgentReport } from "../api/types";

const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));

const REPORT: AgentReport = {
  run_id: "a1", status: "completed", submission: { kind: "url", target: "https://evil.test/x" }, evidence: [],
  narrative: null, proposals: [], gaps: [], tool_calls: [],
  risk: {
    rules_version: "risk-v1", policy: "p", score: 70, level: "high", verdict: "reported_malicious", confidence: "high",
    conflicting: false, summary: "Listed by a provider.", contributions: [], not_checked: {}, considered: {},
  },
};
const AGENT = { id: "a1", at: "2026-11-30T10:00:00Z", workflow: "agent", kind: "url", target: "https://evil.test/x", status: "completed", severity: null, verdict: "reported_malicious" };
const FAILED = { ...AGENT, id: "a2", status: "failed", verdict: null };
const LEGACY = { id: "l1", at: "2026-11-29T10:00:00Z", workflow: "report", kind: "domain", target: "old.test", status: "completed", severity: "high" };

function serve(list: () => Promise<Response>, calls: string[] = []) {
  vi.stubGlobal("fetch", vi.fn((url: string) => {
    calls.push(url);
    if (url === "/api/investigations") return list();
    if (url === "/api/investigations/a1") return json({ ...AGENT, report: REPORT });
    if (url === "/api/investigations/a2") return json({ ...FAILED, report: null });
    if (url === "/api/graph") return json({ nodes: [], edges: [] });
    return json({ status: "ok", app: "AegisGraph", env: "dev" });
  }));
  return calls;
}
const tab = (name: string) => within(screen.getByRole("navigation")).getByRole("button", { name });

beforeEach(() => { sessionStorage.clear(); });
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("History with agent investigations", () => {
  it("shows status and the server's verdict next to legacy rows, which are unchanged", async () => {
    serve(() => json([AGENT, LEGACY]));
    render(<App />);
    await userEvent.click(tab("History"));
    const agentRow = (await screen.findByText("url:https://evil.test/x")).closest("tr")!;
    expect(within(agentRow).getByText("Reported malicious by threat-intel providers")).toBeInTheDocument();
    expect(within(agentRow).getByText("completed")).toBeInTheDocument();
    const legacyRow = screen.getByText("domain:old.test").closest("tr")!;
    expect(within(legacyRow).getByText("High risk")).toBeInTheDocument();
  });

  it("opens an agent row in the Analyze view with the stored report", async () => {
    const calls = serve(() => json([AGENT, LEGACY]));
    render(<App />);
    await userEvent.click(tab("History"));
    const row = (await screen.findByText("url:https://evil.test/x")).closest("tr")!;
    await userEvent.click(within(row).getByRole("button", { name: "Open" }));
    expect(await screen.findByRole("region", { name: "Risk assessment" })).toHaveTextContent("Listed by a provider.");
    expect(tab("Analyze")).toHaveAttribute("aria-current", "page");
    expect(calls).toContain("/api/investigations/a1");
  });

  it("opening a failed agent run explains there is no report", async () => {
    serve(() => json([FAILED]));
    render(<App />);
    await userEvent.click(tab("History"));
    await userEvent.click(await screen.findByRole("button", { name: "Open" }));
    expect(await screen.findByText("This investigation has no stored agent report.")).toBeInTheDocument();
  });

  it("opens a legacy row in Investigate, as before", async () => {
    serve(() => json([LEGACY]));
    render(<App />);
    await userEvent.click(tab("History"));
    await userEvent.click(await screen.findByRole("button", { name: "Open" }));
    expect(tab("Investigate")).toHaveAttribute("aria-current", "page");
  });

  it("keeps the empty and error states", async () => {
    serve(() => json([]));
    render(<App />);
    await userEvent.click(tab("History"));
    expect(await screen.findByText("No investigations yet")).toBeInTheDocument();
    cleanup();
    serve(() => json({ detail: "Database unavailable" }, 503));
    render(<App />);
    await userEvent.click(tab("History"));
    expect(await screen.findByText("Could not load history")).toBeInTheDocument();
    expect(screen.getByText("Database unavailable")).toBeInTheDocument();
  });
});
