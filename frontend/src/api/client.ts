import type {
  GraphSnapshot, Health, IngestResult, InvestigateResponse, InvestigationDetail, InvestigationSummary, Workflow,
} from "./types";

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

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  const token = getToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };
  try {
    res = await fetch(`/api${path}`, { ...init, headers });
  } catch {
    throw new ApiError("Cannot reach the API. Is the backend running on port 8000?", 0);
  }
  if (res.status === 401) onUnauthorized?.();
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
  investigations: () => request<InvestigationSummary[]>("/investigations"),
  investigation: (id: string) => request<InvestigationDetail>(`/investigations/${encodeURIComponent(id)}`),
};

export const errorMessage = (e: unknown): string => (e instanceof Error ? e.message : "Unexpected error");