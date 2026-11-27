import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, errorMessage } from "../api/client";

const respond = (body: BodyInit | null, status: number) =>
  vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(new Response(body, { status }))));

afterEach(() => vi.unstubAllGlobals());

describe("api client errors", () => {
  it("surfaces string details (404/413/422 from the API)", async () => {
    respond(JSON.stringify({ detail: "Request body too large" }), 413);
    await expect(api.graph()).rejects.toMatchObject({ message: "Request body too large", status: 413 });
  });
  it("joins validation error arrays without needing the echoed input", async () => {
    respond(JSON.stringify({ detail: [{ loc: ["body", "indicators"], msg: "Input should be a valid list" }, { loc: [], msg: "second" }] }), 422);
    await expect(api.ingest([])).rejects.toThrow("Input should be a valid list; second");
  });
  it("falls back to the status for non-JSON error bodies", async () => {
    respond("<html>Oops</html>", 500);
    await expect(api.health()).rejects.toThrow("Request failed (500)");
  });
  it("explains gateway errors (proxy cannot reach the backend)", async () => {
    for (const status of [502, 503, 504]) {
      respond("<html>Bad gateway</html>", status);
      await expect(api.health()).rejects.toThrow(`Cannot reach the API (gateway error ${status})`);
    }
  });
  it("reports an unreachable API", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new TypeError("fetch failed"))));
    const err = await api.health().catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 0 });
    expect(errorMessage(err)).toMatch(/Cannot reach the API/);
    expect(errorMessage("weird")).toBe("Unexpected error");
  });
  it("sends investigate requests as JSON POST to /api", async () => {
    const fn = vi.fn(() => Promise.resolve(new Response(JSON.stringify({ workflow: "report", reports: [] }), { status: 200 })));
    vi.stubGlobal("fetch", fn);
    await api.investigate("ip:1.1.1.1", "triage");
    const [url, init] = fn.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/investigate");
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body as string)).toEqual({ workflow: "triage", indicators: ["ip:1.1.1.1"] });
  });
});