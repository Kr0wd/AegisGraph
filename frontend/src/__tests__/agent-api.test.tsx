import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, clearToken, saveBlob, setToken, setUnauthorizedHandler } from "../api/client";
import type { AgentReport, Proposal } from "../api/types";
import { useProposals } from "../hooks/useProposals";
import { useSubmission } from "../hooks/useSubmission";

const REPORT: AgentReport = {
  run_id: "r1", status: "completed", submission: { kind: "url" }, evidence: [], narrative: null, proposals: [],
  gaps: ["AI narrative unavailable: no LLM configured"], tool_calls: [],
  risk: {
    rules_version: "risk-v1", policy: "p", score: 0, level: "unknown", verdict: "unknown", confidence: "none",
    conflicting: false, summary: "s", contributions: [], not_checked: {}, considered: {},
  },
};
const PROPOSAL: Proposal = {
  id: "p1", investigation_id: "r1", action: "block_recommendation", target: "evil.test", evidence_ids: ["E1"],
  risk_verdict: "reported_malicious", risk_score: 70, rules_version: "risk-v1", status: "draft",
  created_at: "2026-11-29T00:00:00Z", decided_at: null, decision_note: null,
};

const json = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
const mock = (fn: (url: string, init?: RequestInit) => Promise<Response>) => {
  const spy = vi.fn(fn);
  vi.stubGlobal("fetch", spy);
  return spy;
};
const lastInit = (spy: ReturnType<typeof mock>) => spy.mock.calls.at(-1)![1] as RequestInit;

beforeEach(() => setToken("tok"));
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  clearToken();
  setUnauthorizedHandler(null);
});

describe("agent api methods", () => {
  it("submits {target} with the bearer token and returns the report", async () => {
    const spy = mock(() => json(REPORT));
    expect(await api.submit("https://evil.test/x")).toEqual(REPORT);
    expect(spy.mock.calls[0][0]).toBe("/api/submissions");
    expect(lastInit(spy)).toMatchObject({ method: "POST", body: JSON.stringify({ target: "https://evil.test/x" }) });
    expect((lastInit(spy).headers as Record<string, string>).Authorization).toBe("Bearer tok");
  });

  it("retrieves a stored investigation and proposals, encoding ids and the status filter", async () => {
    const spy = mock(() => json([]));
    await api.submission("a/b");
    await api.proposals("draft");
    await api.proposals();
    await api.proposal("p 1");
    expect(spy.mock.calls.map((c) => c[0])).toEqual([
      "/api/investigations/a%2Fb", "/api/proposals?status=draft", "/api/proposals", "/api/proposals/p%201",
    ]);
  });

  it("posts the decision, adding a note only when given", async () => {
    const spy = mock(() => json({ ...PROPOSAL, status: "approved" }));
    await api.decide("p1", "approved");
    expect(lastInit(spy).body).toBe(JSON.stringify({ decision: "approved" }));
    await api.decide("p1", "rejected", "not ours");
    expect(spy.mock.calls[1][0]).toBe("/api/proposals/p1/decision");
    expect(lastInit(spy).body).toBe(JSON.stringify({ decision: "rejected", note: "not ours" }));
  });

  it("downloads the export as an authenticated Blob with the server's file name", async () => {
    const spy = mock(() => Promise.resolve(new Response('{"export_version":1}', {
      status: 200, headers: { "Content-Disposition": 'attachment; filename="aegis-investigation-r1.json"' },
    })));
    const { blob, filename } = await api.exportInvestigation("r1");
    expect(spy.mock.calls[0][0]).toBe("/api/investigations/r1/export");
    expect((lastInit(spy).headers as Record<string, string>).Authorization).toBe("Bearer tok");
    expect(filename).toBe("aegis-investigation-r1.json");
    expect(await blob.text()).toBe('{"export_version":1}');
  });

  it("falls back to a default file name", async () => {
    mock(() => Promise.resolve(new Response("{}", { status: 200 })));
    expect((await api.exportInvestigation("r2")).filename).toBe("aegis-investigation-r2.json");
  });

  it("saveBlob clicks a temporary download link and releases the object URL", () => {
    const revoke = vi.fn();
    vi.stubGlobal("URL", { createObjectURL: () => "blob:x", revokeObjectURL: revoke });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    saveBlob(new Blob(["{}"]), "f.json");
    expect(click).toHaveBeenCalledOnce();
    expect(revoke).toHaveBeenCalledWith("blob:x");
  });
});

describe("agent api errors", () => {
  const cases: [number, unknown, string][] = [
    [401, { detail: "Invalid or missing API key" }, "Invalid or missing API key"],
    [403, { detail: "A per-user API token is required for this endpoint" }, "A per-user API token is required for this endpoint"],
    [404, { detail: "Proposal not found" }, "Proposal not found"],
    [409, { detail: "Proposal was already decided" }, "Proposal was already decided"],
    [422, { detail: [{ loc: ["body", "target"], msg: "String should have at least 1 character" }] }, "String should have at least 1 character"],
    [422, { detail: "Proposal is not eligible for approval" }, "Proposal is not eligible for approval"],
    [503, { detail: "Too many investigations running; retry shortly" }, "Too many investigations running; retry shortly"],
  ];
  it.each(cases)("%i keeps the backend's message and status", async (status, body, message) => {
    mock(() => json(body, status));
    await expect(api.decide("p1", "approved")).rejects.toMatchObject({ message, status });
    await expect(api.submit("x")).rejects.toMatchObject({ message, status });
  });

  it("a 503 without a JSON detail is still reported as a gateway error", async () => {
    mock(() => Promise.resolve(new Response("<html>down</html>", { status: 503 })));
    await expect(api.submit("x")).rejects.toThrow("gateway error 503");
  });

  it("calls the unauthorized handler on 401 for submit, decisions and export", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    mock(() => json({ detail: "Invalid or missing API key" }, 401));
    await api.submit("x").catch(() => {});
    await api.decide("p1", "approved").catch(() => {});
    await api.exportInvestigation("r1").catch(() => {});
    expect(handler).toHaveBeenCalledTimes(3);
  });

  it("does not call it for 403", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    mock(() => json({ detail: "forbidden" }, 403));
    await api.exportInvestigation("r1").catch(() => {});
    expect(handler).not.toHaveBeenCalled();
  });

  it("reports a network failure on every kind of call", async () => {
    mock(() => Promise.reject(new TypeError("fetch failed")));
    for (const call of [() => api.submit("x"), () => api.proposals(), () => api.exportInvestigation("r1")]) {
      const err = await call().catch((e) => e);
      expect(err).toBeInstanceOf(ApiError);
      expect(err).toMatchObject({ status: 0 });
    }
  });
});

describe("useSubmission", () => {
  it("goes idle -> loading -> done and tells the caller the server stored it", async () => {
    mock(() => json(REPORT));
    const onDone = vi.fn();
    const { result } = renderHook(() => useSubmission(onDone));
    expect(result.current.state.status).toBe("idle");
    let p!: Promise<void>;
    act(() => { p = result.current.submit("evil.test"); });
    expect(result.current.state).toEqual({ status: "loading", target: "evil.test" });
    await act(() => p);
    expect(result.current.state).toEqual({ status: "done", report: REPORT });
    expect(onDone).toHaveBeenCalledOnce();
  });

  it.each([[403, "forbidden"], [422, "bad target"], [503, "busy"]])("shows a %i as an error and does not notify", async (status, detail) => {
    mock(() => json({ detail }, status));
    const onDone = vi.fn();
    const { result } = renderHook(() => useSubmission(onDone));
    await act(() => result.current.submit("x"));
    expect(result.current.state).toEqual({ status: "error", target: "x", message: detail });
    expect(onDone).not.toHaveBeenCalled();
  });

  it("shows a network error", async () => {
    mock(() => Promise.reject(new TypeError("x")));
    const { result } = renderHook(() => useSubmission());
    await act(() => result.current.submit("x"));
    expect(result.current.state).toMatchObject({ status: "error", message: expect.stringContaining("Cannot reach the API") });
  });

  it("ignores a superseded request", async () => {
    let first!: (r: Response) => void;
    let calls = 0;
    mock(() => (++calls === 1 ? new Promise<Response>((r) => { first = r; }) : json({ ...REPORT, run_id: "second" })));
    const { result } = renderHook(() => useSubmission());
    let p1!: Promise<void>;
    act(() => { p1 = result.current.submit("a"); });
    await act(() => result.current.submit("b"));
    first(new Response(JSON.stringify(REPORT), { status: 200 }));
    await act(() => p1);
    expect(result.current.state).toMatchObject({ status: "done", report: { run_id: "second" } });
  });

  it("reopens a stored agent report, and refuses a missing or legacy one", async () => {
    mock(() => json({ id: "r1", report: REPORT }));
    const { result } = renderHook(() => useSubmission());
    await act(() => result.current.open("r1"));
    expect(result.current.state).toMatchObject({ status: "done", report: { run_id: "r1" } });

    mock(() => json({ id: "r1", report: { workflow: "report", observed: {}, assessment: null, gaps: [] } }));
    await act(() => result.current.open("r1"));
    expect(result.current.state).toMatchObject({ status: "error", message: "This investigation has no stored agent report." });

    mock(() => json({ detail: "Investigation not found" }, 404));
    await act(() => result.current.open("nope"));
    expect(result.current.state).toMatchObject({ status: "error", message: "Investigation not found" });
  });
});

describe("useProposals", () => {
  it("loads the list, passing the filter", async () => {
    const spy = mock(() => json([PROPOSAL]));
    const { result } = renderHook(() => useProposals("draft"));
    expect(result.current.state.status).toBe("loading");
    await waitFor(() => expect(result.current.state.status).toBe("ready"));
    expect(result.current.proposals).toEqual([PROPOSAL]);
    expect(spy.mock.calls[0][0]).toBe("/api/proposals?status=draft");
  });

  it.each([[401, "Invalid or missing API key"], [403, "token required"], [503, "Database unavailable"]])("lists with a %i as an error state", async (status, detail) => {
    mock(() => json({ detail }, status));
    const { result } = renderHook(() => useProposals());
    await waitFor(() => expect(result.current.state).toEqual({ status: "error", message: detail }));
    expect(result.current.proposals).toEqual([]);
  });

  it("a decision replaces the listed proposal and clears busy", async () => {
    mock((url) => (url.endsWith("/decision") ? json({ ...PROPOSAL, status: "approved", decision_note: "ok" }) : json([PROPOSAL])));
    const { result } = renderHook(() => useProposals());
    await waitFor(() => expect(result.current.state.status).toBe("ready"));
    await act(() => result.current.decide("p1", "approved", "ok"));
    expect(result.current.proposals[0]).toMatchObject({ status: "approved", decision_note: "ok" });
    expect(result.current.busy).toBeNull();
    expect(result.current.actionError).toBeNull();
  });

  it.each([[404, "Proposal not found"], [409, "Proposal was already decided"], [422, "Proposal is not eligible for approval"]])("a %i decision keeps the list and reports the error", async (status, detail) => {
    mock((url) => (url.endsWith("/decision") ? json({ detail }, status) : json([PROPOSAL])));
    const { result } = renderHook(() => useProposals());
    await waitFor(() => expect(result.current.state.status).toBe("ready"));
    let out: unknown = "unset";
    await act(async () => { out = await result.current.decide("p1", "approved"); });
    expect(out).toBeUndefined();
    expect(result.current.actionError).toBe(detail);
    expect(result.current.proposals).toEqual([PROPOSAL]);
    expect(result.current.busy).toBeNull();
  });

  it("downloads an export through saveBlob, and reports a failed one", async () => {
    mock((url) => (url.endsWith("/export")
      ? Promise.resolve(new Response("{}", { status: 200, headers: { "Content-Disposition": 'attachment; filename="e.json"' } }))
      : json([])));
    vi.stubGlobal("URL", { createObjectURL: () => "blob:y", revokeObjectURL: () => {} });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const { result } = renderHook(() => useProposals());
    await waitFor(() => expect(result.current.state.status).toBe("ready"));
    let ok = false;
    await act(async () => { ok = await result.current.download("r1"); });
    expect(ok).toBe(true);
    expect(click).toHaveBeenCalledOnce();

    mock(() => json({ detail: "Export is too large" }, 413));
    await act(async () => { ok = await result.current.download("r1"); });
    expect(ok).toBe(false);
    expect(result.current.actionError).toBe("Export is too large");
  });
});
