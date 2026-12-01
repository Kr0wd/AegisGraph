import { act, renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { useSubmission } from "../hooks/useSubmission";

const reply = (body: unknown, status: number, headers: Record<string, string> = {}) =>
  Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } }));

afterEach(() => vi.unstubAllGlobals());

describe("error messages carry the request id", () => {
  it("appends the id from the body", async () => {
    vi.stubGlobal("fetch", vi.fn(() => reply({ detail: "Investigation failed (run r1)", request_id: "abc123" }, 500)));
    await expect(api.graph()).rejects.toThrow("Investigation failed (run r1) (request abc123)");
  });

  it("falls back to the X-Request-ID header, and adds nothing when there is no id", async () => {
    vi.stubGlobal("fetch", vi.fn(() => reply({ detail: "Nope" }, 404, { "X-Request-ID": "hdr789" })));
    await expect(api.graph()).rejects.toThrow("Nope (request hdr789)");
    vi.stubGlobal("fetch", vi.fn(() => reply({ detail: "Nope" }, 404)));
    await expect(api.graph()).rejects.toThrow(/^Nope$/);
  });
});

describe("submissions are idempotent", () => {
  it("sends the key as a header", async () => {
    const fetchMock = vi.fn((_url: string, _init?: RequestInit) => reply({}, 200));
    vi.stubGlobal("fetch", fetchMock);
    await api.submit("https://a.test/x", "key-123456");
    expect((fetchMock.mock.calls[0][1]!.headers as Record<string, string>)["Idempotency-Key"]).toBe("key-123456");
  });

  it("reuses the key when the same target is retried after an error, and drops it after success", async () => {
    const keys: string[] = [];
    let fail = true;
    vi.stubGlobal("fetch", vi.fn((_url: string, init?: RequestInit) => {
      keys.push((init!.headers as Record<string, string>)["Idempotency-Key"]);
      return fail ? reply({ detail: "boom" }, 500) : reply({ run_id: "r" }, 200);
    }));
    const { result } = renderHook(() => useSubmission());
    await act(() => result.current.submit("https://a.test/x"));
    expect(result.current.state.status).toBe("error");
    fail = false;
    await act(() => result.current.submit("https://a.test/x"));
    expect(result.current.state.status).toBe("done");
    await act(() => result.current.submit("https://a.test/x"));
    expect(keys[1]).toBe(keys[0]); // same request, same key
    expect(keys[2]).not.toBe(keys[1]); // a finished request starts fresh
  });

  it("ignores a second click while the same target is running", async () => {
    let calls = 0;
    vi.stubGlobal("fetch", vi.fn(() => { calls++; return new Promise<Response>(() => {}); }));
    const { result } = renderHook(() => useSubmission());
    act(() => { void result.current.submit("https://a.test/x"); void result.current.submit("https://a.test/x"); });
    expect(calls).toBe(1);
  });
});
