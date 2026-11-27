import { useCallback, useState } from "react";
import { type HistoryEntry, loadHistory, saveHistory, withEntry } from "../lib/history";

export function useHistory() {
  const [entries, setEntries] = useState<HistoryEntry[]>(() => loadHistory());
  const add = useCallback((entry: HistoryEntry) => {
    setEntries((prev) => {
      const next = withEntry(prev, entry);
      saveHistory(next);
      return next;
    });
  }, []);
  const clear = useCallback(() => {
    saveHistory([]);
    setEntries([]);
  }, []);
  return { entries, add, clear };
}