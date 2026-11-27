import type { GraphSnapshot, Health, IngestResult, InvestigateResponse, Workflow } from "./types";

export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

async function readDetail(res: Response): Promise<string> {
  try {
    const body = await res.json();
    const d = body?.detail;
    if (typeof d === "string") return d;
    if (Array.isArray(d)) return d.map((x) => x?.msg ?? "invalid request").join("; ");
  } catch {
    /* non-JSON error body */
  }
  return `Request failed (${res.status})`;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api${path}`, { headers: { "Content-Type": "application/json" }, ...init });
  } catch {
    throw new ApiError("Cannot reach the API. Is the backend running on port 8000?", 0);
  }
  if (!res.ok) {
    // A proxy answers 502/503/504 when the backend itself is down.
    if ([502, 503, 504].includes(res.status)) throw new ApiError(`Cannot reach the API (gateway error ${res.status}). Is the backend running?`, res.status);
    throw new ApiError(await readDetail(res), res.status);
  }
  return (await res.json()) as T;
}

const post = (body: unknown): RequestInit => ({ method: "POST", body: JSON.stringify(body) });

export const api = {
  health: () => request<Health>("/health"),
  graph: () => request<GraphSnapshot>("/graph"),
  ingest: (indicators: object[], relationships: object[] = []) =>
    request<IngestResult>("/ingest", post({ indicators, relationships })),
  investigate: (indicator: string, workflow: Workflow = "report") =>
    request<InvestigateResponse>("/investigate", post({ workflow, indicators: [indicator] })),
};

export const errorMessage = (e: unknown): string => (e instanceof Error ? e.message : "Unexpected error");