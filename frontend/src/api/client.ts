import type {
  AgentInvestigationDetail, AgentReport, Decision, GraphSnapshot, Health, IngestResult, InvestigateResponse,
  InvestigationDetail, InvestigationSummary, Proposal, ProposalStatus, Workflow,
} from "./types";

export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

/** The server's error text and the request id it logged (body, else the X-Request-ID header), for support. */
async function readError(res: Response): Promise<{ detail: string | null; id: string | null }> {
  let detail: string | null = null;
  let id = res.headers.get("X-Request-ID");
  try {
    const body = await res.json();
    const d = body?.detail;
    if (typeof d === "string") detail = d;
    else if (Array.isArray(d)) detail = d.map((x) => x?.msg ?? "invalid request").join("; ");
    if (typeof body?.request_id === "string") id = body.request_id;
  } catch {
    /* non-JSON error body */
  }
  return { detail, id };
}

// The personal API token lives in sessionStorage: gone when the tab closes, never written to localStorage.
const TOKEN_KEY = "aegis.token";
export function getToken(): string | null {
  try { return sessionStorage.getItem(TOKEN_KEY); } catch { return null; }
}
export function setToken(token: string): void {
  try { sessionStorage.setItem(TOKEN_KEY, token); } catch { /* storage unavailable: the token lasts until reload */ }
}
export function clearToken(): void {
  try { sessionStorage.removeItem(TOKEN_KEY); } catch { /* nothing to clear */ }
}

let onUnauthorized: (() => void) | null = null;
/** Called whenever the API answers 401, so the app can ask for a token. */
export function setUnauthorizedHandler(fn: (() => void) | null): void {
  onUnauthorized = fn;
}

async function send(path: string, init?: RequestInit): Promise<Response> {
  let res: Response;
  const token = getToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(init?.headers as Record<string, string> | undefined),
  };
  try {
    res = await fetch(`/api${path}`, { ...init, headers });
  } catch {
    throw new ApiError("Cannot reach the API. Is the backend running on port 8000?", 0);
  }
  if (res.status === 401) onUnauthorized?.();
  if (!res.ok) {
    const { detail, id } = await readError(res);
    // A proxy answers 502/503/504 when the backend itself is down; a backend 503 carries its own reason.
    if (detail === null && [502, 503, 504].includes(res.status)) throw new ApiError(`Cannot reach the API (gateway error ${res.status}). Is the backend running?`, res.status);
    throw new ApiError(`${detail ?? `Request failed (${res.status})`}${id ? ` (request ${id})` : ""}`, res.status);
  }
  return res;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  return (await (await send(path, init)).json()) as T;
}

const post = (body: unknown): RequestInit => ({ method: "POST", body: JSON.stringify(body) });

export const api = {
  health: () => request<Health>("/health"),
  graph: () => request<GraphSnapshot>("/graph"),
  ingest: (indicators: object[], relationships: object[] = []) =>
    request<IngestResult>("/ingest", post({ indicators, relationships })),
  investigate: (indicator: string, workflow: Workflow = "report") =>
    request<InvestigateResponse>("/investigate", post({ workflow, indicators: [indicator] })),
  investigations: () => request<InvestigationSummary[]>("/investigations"),
  investigation: (id: string) => request<InvestigationDetail>(`/investigations/${encodeURIComponent(id)}`),
  /** Run the investigation agent (synchronous, can take a minute). Needs a personal token: a shared key gets 403. */
  submit: (target: string, idempotencyKey?: string) =>
    request<AgentReport>("/submissions", {
      ...post({ target }),
      ...(idempotencyKey ? { headers: { "Idempotency-Key": idempotencyKey } } : {}),
    }),
  /** A stored agent investigation (owner only); its `report` is an AgentReport. */
  submission: (id: string) => request<AgentInvestigationDetail>(`/investigations/${encodeURIComponent(id)}`),
  proposals: (status?: ProposalStatus) =>
    request<Proposal[]>(`/proposals${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  proposal: (id: string) => request<Proposal>(`/proposals/${encodeURIComponent(id)}`),
  decide: (id: string, decision: Decision, note?: string) =>
    request<Proposal>(`/proposals/${encodeURIComponent(id)}/decision`, post({ decision, ...(note ? { note } : {}) })),
  /** Server-side sign-out: revokes the token this request carries. */
  revokeCurrentToken: async (): Promise<void> => { await send("/tokens/current", { method: "DELETE" }); },
  /** The JSON export as a Blob, fetched with the bearer token (a plain link cannot send it). */
  exportInvestigation: async (id: string): Promise<{ blob: Blob; filename: string }> => {
    const res = await send(`/investigations/${encodeURIComponent(id)}/export`);
    const name = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") ?? "")?.[1];
    return { blob: await res.blob(), filename: name ?? `aegis-investigation-${id}.json` };
  },
};

/** Hand a Blob to the browser as a file download. */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export const errorMessage = (e: unknown): string => (e instanceof Error ? e.message : "Unexpected error");