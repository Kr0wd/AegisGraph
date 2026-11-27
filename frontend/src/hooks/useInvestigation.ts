import { useCallback, useRef, useState } from "react";
import { api, errorMessage } from "../api/client";
import type { Workflow } from "../api/types";
import { type HistoryEntry, newEntry } from "../lib/history";

export type InvestigationState =
  | { status: "idle" }
  | { status: "loading"; target: string }
  | { status: "error"; target: string; message: string }
  | { status: "done"; entry: HistoryEntry };

export function useInvestigation(onDone: (entry: HistoryEntry) => void) {
  const [state, setState] = useState<InvestigationState>({ status: "idle" });
  const latest = useRef(0);

  const run = useCallback(
    async (target: string, workflow: Workflow = "report") => {
      const ticket = ++latest.current;
      setState({ status: "loading", target });
      try {
        const res = await api.investigate(target, workflow);
        const report = res.reports[0];
        if (ticket !== latest.current) return; // a newer request superseded this one
        if (!report) throw new Error("The API returned no report.");
        const entry = newEntry(workflow, target, report);
        onDone(entry);
        setState({ status: "done", entry });
      } catch (e) {
        if (ticket === latest.current) setState({ status: "error", target, message: errorMessage(e) });
      }
    },
    [onDone],
  );

  const open = useCallback((entry: HistoryEntry) => {
    latest.current++;
    setState({ status: "done", entry });
  }, []);

  return { state, run, open };
}