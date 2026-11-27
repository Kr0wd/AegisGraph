import type { InvestigationReport } from "../api/types";

export interface HistoryEntry {
  id: string;
  at: string; // ISO timestamp
  workflow: string;
  target: string;
  report: InvestigationReport;
}

export const HISTORY_KEY = "aegis.history.v1";
export const HISTORY_LIMIT = 50;

export function loadHistory(storage: Pick<Storage, "getItem"> = localStorage): HistoryEntry[] {
  try {
    const parsed = JSON.parse(storage.getItem(HISTORY_KEY) ?? "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveHistory(entries: HistoryEntry[], storage: Pick<Storage, "setItem"> = localStorage): void {
  try {
    storage.setItem(HISTORY_KEY, JSON.stringify(entries));
  } catch {
    /* storage unavailable or full: history just won't persist */
  }
}

export function withEntry(entries: HistoryEntry[], entry: HistoryEntry): HistoryEntry[] {
  return [entry, ...entries].slice(0, HISTORY_LIMIT);
}

export function newEntry(workflow: string, target: string, report: InvestigationReport): HistoryEntry {
  return { id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`, at: new Date().toISOString(), workflow, target, report };
}