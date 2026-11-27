import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import type { InvestigationReport } from "../api/types";

const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));

const REPORT: InvestigationReport = {
  workflow: "report",
  observed: {
    origin: "graph", indicator: "domain:evil.test", in_graph: true, details: { type: "domain", value: "evil.test" },
    related: [{ type: "ip", value: "203.0.113.7", hops: 1 }],
    evidence: [{ id: "E1", source: "domain:evil.test", relation: "resolves_to", target: "ip:203.0.113.7" }],
  },
  assessment: { origin: "ai", severity: "high", summary: "Looks malicious.", rationale: "Resolves to a known bad IP.", recommended_actions: ["Block it"], cited_evidence: ["E1"] },
  gaps: ["1 tool call(s) failed"],
};
const EMPTY = { nodes: [], edges: [] };
const tab = () => within(screen.getByRole("navigation")).getByRole("button", { name: "Investigate" });
const submit = () => screen.getAllByRole("button", { name: /Investigat/ }).find((b) => b.getAttribute("type") === "submit")!;

type Routes = Record<string, () => Promise<Response>>;
function mockApi(routes: Routes) {
  const fn = vi.fn((url: string, _init?: RequestInit) => {
    const handler = routes[url];
    return handler ? handler() : json({ detail: "not mocked" }, 500);
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

beforeEach(() => localStorage.clear());
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("App", () => {
  it("shows an empty state from the real graph response, offering labelled demo data", async () => {
    mockApi({ "/api/graph": () => json(EMPTY), "/api/health": () => json({ status: "ok", app: "AegisGraph", env: "dev" }) });
    render(<App />);
    expect(await screen.findByText("The graph is empty")).toBeInTheDocument();
    expect(screen.getByText(/synthetic sample indicators, not real threat intelligence/)).toBeInTheDocument();
    expect(await screen.findByText("Online")).toBeInTheDocument();
  });

  it("shows an error state with retry when the API is unreachable", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new TypeError("network"))));
    render(<App />);
    expect(await screen.findByText("Could not load the graph")).toBeInTheDocument();
    expect(screen.getByText(/Cannot reach the API/)).toBeInTheDocument();
    expect(screen.getByText("Unreachable")).toBeInTheDocument();
  });

  it("runs an investigation and separates observed data from the AI assessment", async () => {
    const fetchMock = mockApi({
      "/api/graph": () => json(EMPTY),
      "/api/health": () => json({ status: "ok", app: "AegisGraph", env: "dev" }),
      "/api/investigate": () => json({ workflow: "report", reports: [REPORT] }),
    });
    const user = userEvent.setup();
    render(<App />);
    await user.click(tab());
    await user.type(screen.getByLabelText(/URL, domain/), "https://Evil.test/login");
    await user.click(submit());

    expect(await screen.findByRole("heading", { name: "domain:evil.test" })).toBeInTheDocument();
    const call = fetchMock.mock.calls.find((c) => c[0] === "/api/investigate")!;
    expect(JSON.parse((call[1] as RequestInit).body as string)).toEqual({ workflow: "report", indicators: ["domain:evil.test"] });
    expect(screen.getByText("High risk")).toBeInTheDocument();
    expect(screen.getByText("From graph")).toBeInTheDocument();
    expect(screen.getByText(/AI-generated/)).toBeInTheDocument();
    expect(screen.getByText("Looks malicious.")).toBeInTheDocument();
    expect(screen.getByText("cited by AI")).toBeInTheDocument();
    expect(screen.getByText("1 tool call(s) failed")).toBeInTheDocument();
    expect(JSON.parse(localStorage.getItem("aegis.history.v1")!)).toHaveLength(1);
  });

  it("validates input locally and shows API errors", async () => {
    mockApi({
      "/api/graph": () => json(EMPTY),
      "/api/health": () => json({ status: "ok", app: "x", env: "dev" }),
      "/api/investigate": () => json({ detail: "invalid indicator id" }, 422),
    });
    const user = userEvent.setup();
    render(<App />);
    await user.click(tab());
    await user.click(submit());
    expect(await screen.findByText(/IP address, CVE ID/)).toBeInTheDocument();

    await user.type(screen.getByLabelText(/URL, domain/), "evil.test");
    await user.click(submit());
    await waitFor(() => expect(screen.getByText("invalid indicator id")).toBeInTheDocument());
    expect(screen.getByText(/failed/)).toBeInTheDocument();
  });

  it("offers to add an unknown indicator to the graph", async () => {
    const unknown: InvestigationReport = {
      workflow: "report", assessment: null, gaps: ["indicator not found in graph; no assessment made"],
      observed: { origin: "graph", indicator: "domain:new.test", in_graph: false, details: {}, related: [], evidence: [] },
    };
    mockApi({
      "/api/graph": () => json(EMPTY),
      "/api/health": () => json({ status: "ok", app: "x", env: "dev" }),
      "/api/investigate": () => json({ workflow: "report", reports: [unknown] }),
    });
    const user = userEvent.setup();
    render(<App />);
    await user.click(tab());
    await user.type(screen.getByLabelText(/URL, domain/), "new.test");
    await user.click(submit());
    expect(await screen.findByText("Not in the graph")).toBeInTheDocument();
    expect(screen.getByText("Not assessed")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add to graph and investigate" })).toBeInTheDocument();
  });
});