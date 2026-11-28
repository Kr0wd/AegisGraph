import { useCallback, useEffect, useState } from "react";
import { api, errorMessage } from "../api/client";
import { type HistoryEntry, fromSummary } from "../lib/history";

export type HistoryState =
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "ready"; entries: HistoryEntry[] };

/** The signed-in user's investigation history, read from the API (never from browser storage). */
export function useHistory() {
  const [state, setState] = useState<HistoryState>({ status: "loading" });
  const refresh = useCallback(async () => {
    try {
      const rows = await api.investigations();
      setState({ status: "ready", entries: rows.map(fromSummary) });
    } catch (e) {
      setState({ status: "error", message: errorMessage(e) });
    }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);
  return { state, entries: state.status === "ready" ? state.entries : [], refresh };
}
