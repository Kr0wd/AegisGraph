import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { clearToken, setToken } from "../api/client";
import type { Proposal } from "../api/types";
import { Proposals } from "../pages/Proposals";

const P1: Proposal = {
  id: "p1", investigation_id: "inv1", action: "block_recommendation", target: "evil.test", evidence_ids: ["E1", "E2"],
  risk_verdict: "reported_malicious", risk_score: 70, rules_version: "risk-v1", status: "draft",
  created_at: "2026-11-29T00:00:00Z", decided_at: null, decision_note: null,
};
const P2: Proposal = { ...P1, id: "p2", investigation_id: "inv2", target: "other.test", status: "approved", decided_at: "2026-11-30T00:00:00Z" };

const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));

interface Server { store: Proposal[]; decisionReply?: () => Promise<Response>; calls: { url: string; method: string; body?: string }[] }
function serve(initial: Proposal[], decisionReply?: () => Promise<Response>): Server {
  const s: Server = { store: [...initial], decisionReply, calls: [] };
  vi.stubGlobal("fetch", vi.fn((url: string, init?: RequestInit) => {
    s.calls.push({ url, method: init?.method ?? "GET", body: init?.body as string | undefined });
    if (url.endsWith("/decision")) {
      if (s.decisionReply) return s.decisionReply();
      const { decision } = JSON.parse(init!.body as string);
      s.store = s.store.map((p) => (p.id === "p1" ? { ...p, status: decision } : p));
      return json(s.store[0]);
    }
    if (url.endsWith("/export")) {
      return Promise.resolve(new Response("{}", { status: 200, headers: { "Content-Disposition": 'attachment; filename="e.json"' } }));
    }
    const status = new URL(url, "http://x").searchParams.get("status");
    return json(s.store.filter((p) => !status || p.status === status));
  }));
  return s;
}
const decisions = (s: Server) => s.calls.filter((c) => c.url.endsWith("/decision"));
const lists = (s: Server) => s.calls.filter((c) => c.url.startsWith("/api/proposals") && !c.url.endsWith("/decision"));

beforeEach(() => setToken("tok"));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  clearToken();
});

describe("Proposals tab", () => {
  it("lists proposals, shows the standing notices and expandable details", async () => {
    serve([P1, P2]);
    render(<Proposals />);
    expect(await screen.findByText("Recommend blocking evil.test")).toBeInTheDocument();
    expect(screen.getByText("Records a decision only; nothing is blocked.")).toBeInTheDocument();
    expect(screen.getByText(/Owner approval, not four-eyes approval\./)).toBeInTheDocument();
    const card = screen.getByRole("article", { name: "Proposal for evil.test" });
    expect(within(card).queryByText("inv1")).toBeNull();
    await userEvent.click(within(card).getByRole("button", { name: "Details" }));
    expect(within(card).getByText("inv1")).toBeInTheDocument();
    expect(within(card).getByText("E1, E2")).toBeInTheDocument();
  });

  it("shows an empty state and a load error with retry", async () => {
    serve([]);
    render(<Proposals />);
    expect(await screen.findByText("No proposals")).toBeInTheDocument();
    cleanup();
    vi.stubGlobal("fetch", vi.fn(() => json({ detail: "Database unavailable" }, 503)));
    render(<Proposals />);
    expect(await screen.findByText("Database unavailable")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });

  it("filters through the API", async () => {
    const s = serve([P1, P2]);
    render(<Proposals />);
    await screen.findByText("Recommend blocking other.test");
    await userEvent.selectOptions(screen.getByLabelText("Show"), "approved");
    await waitFor(() => expect(screen.queryByText("Recommend blocking evil.test")).toBeNull());
    expect(screen.getByText("Recommend blocking other.test")).toBeInTheDocument();
    expect(lists(s).at(-1)!.url).toBe("/api/proposals?status=approved");
  });

  it("only drafts can be decided", async () => {
    serve([P2]);
    render(<Proposals />);
    await screen.findByText("Recommend blocking other.test");
    expect(screen.queryByRole("button", { name: /Approve/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /Reject/ })).toBeNull();
  });
});

describe("decisions", () => {
  it("never calls the decision API until Confirm is clicked, and Cancel sends nothing", async () => {
    const s = serve([P1]);
    render(<Proposals />);
    await userEvent.click(await screen.findByRole("button", { name: "Approve…" }));
    expect(screen.getByText(/This is final. It records a decision only; nothing is blocked\./)).toBeInTheDocument();
    expect(decisions(s)).toHaveLength(0);
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("group", { name: "Confirm decision" })).toBeNull();
    expect(decisions(s)).toHaveLength(0);
  });

  it("sends the confirmed decision with the trimmed note, then refreshes the list", async () => {
    const s = serve([P1]);
    render(<Proposals />);
    await userEvent.click(await screen.findByRole("button", { name: "Reject…" }));
    await userEvent.type(screen.getByLabelText("Note (optional)"), "  not ours ");
    const before = lists(s).length;
    await userEvent.click(screen.getByRole("button", { name: "Confirm rejection" }));
    const card = screen.getByRole("article", { name: "Proposal for evil.test" });
    await waitFor(() => expect(within(card).getByText("Rejected")).toBeInTheDocument());
    expect(decisions(s)).toHaveLength(1);
    expect(decisions(s)[0]).toMatchObject({ url: "/api/proposals/p1/decision", method: "POST", body: JSON.stringify({ decision: "rejected", note: "not ours" }) });
    expect(lists(s).length).toBeGreaterThan(before); // refetched after the decision
    expect(screen.queryByRole("group", { name: "Confirm decision" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Approve/ })).toBeNull(); // no longer a draft
  });

  it("omits a blank note and limits the note to 500 characters", async () => {
    const s = serve([P1]);
    render(<Proposals />);
    await userEvent.click(await screen.findByRole("button", { name: "Approve…" }));
    const box = screen.getByLabelText("Note (optional)");
    expect(box).toHaveAttribute("maxlength", "500");
    await userEvent.type(box, "   ");
    await userEvent.click(screen.getByRole("button", { name: "Confirm approval" }));
    await waitFor(() => expect(decisions(s)).toHaveLength(1));
    expect(decisions(s)[0].body).toBe(JSON.stringify({ decision: "approved" }));
  });

  it.each([
    [404, "Proposal not found"],
    [409, "Proposal was already decided"],
    [422, "Proposal is not eligible for approval"],
  ])("shows a %i clearly, keeps the confirmation open and refreshes", async (status, detail) => {
    const s = serve([P1], () => json({ detail }, status));
    render(<Proposals />);
    await userEvent.click(await screen.findByRole("button", { name: "Approve…" }));
    const before = lists(s).length;
    await userEvent.click(screen.getByRole("button", { name: "Confirm approval" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(detail);
    expect(screen.getByRole("group", { name: "Confirm decision" })).toBeInTheDocument();
    await waitFor(() => expect(lists(s).length).toBeGreaterThan(before));
    expect(decisions(s)).toHaveLength(1); // no automatic retry
  });

  it("shows a 422 note error from the API", async () => {
    serve([P1], () => json({ detail: "Note contains control characters" }, 422));
    render(<Proposals />);
    await userEvent.click(await screen.findByRole("button", { name: "Approve…" }));
    await userEvent.click(screen.getByRole("button", { name: "Confirm approval" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Note contains control characters");
  });

  it("makes no decision call on its own while loading, refreshing or switching filters", async () => {
    const s = serve([P1, P2]);
    render(<Proposals />);
    await screen.findByText("Recommend blocking evil.test");
    await userEvent.selectOptions(screen.getByLabelText("Show"), "draft");
    await userEvent.selectOptions(screen.getByLabelText("Show"), "");
    expect(decisions(s)).toHaveLength(0);
  });
});

describe("export", () => {
  it("downloads the investigation export through the authenticated client", async () => {
    const s = serve([P1]);
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:z", revokeObjectURL: () => {} }));
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    render(<Proposals />);
    await userEvent.click(await screen.findByRole("button", { name: "Export investigation (JSON)" }));
    await waitFor(() => expect(click).toHaveBeenCalledOnce());
    expect(s.calls.some((c) => c.url === "/api/investigations/inv1/export")).toBe(true);
  });

  it("shows an export failure", async () => {
    serve([P1]);
    render(<Proposals />);
    const button = await screen.findByRole("button", { name: "Export investigation (JSON)" });
    vi.stubGlobal("fetch", vi.fn(() => json({ detail: "Export is too large" }, 413)));
    await userEvent.click(button);
    expect(await screen.findByRole("alert")).toHaveTextContent("Export is too large");
  });
});
