import { useCallback, useRef, useState } from "react";
import { api, errorMessage } from "../api/client";
import type { Workflow } from "../api/types";
import { type HistoryEntry, type ReportEntry, fromDetail, fromReport } from "../lib/history";

export type InvestigationState =
  | { status: "idle" }
  | { status: "loading"; target: string }
  | { status: "error"; target: string; message: string }
  | { status: "done"; entry: ReportEntry };

export function useInvestigation(onDone: () => void) {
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
        setState({ status: "done", entry: fromReport(workflow, report, res.saved_ids?.[0]) });
        onDone(); // the server stored it: reload the history list
      } catch (e) {
        if (ticket === latest.current) setState({ status: "error", target, message: errorMessage(e) });
      }
    },
    [onDone],
  );

  /** Show a history row; its full report is fetched from the API when the row only has the summary. */
  const open = useCallback(async (entry: HistoryEntry) => {
    const ticket = ++latest.current;
    if (entry.report) {
      setState({ status: "done", entry: { ...entry, report: entry.report } });
      return;
    }
    setState({ status: "loading", target: entry.target });
    try {
      const full = fromDetail(await api.investigation(entry.id));
      if (ticket !== latest.current) return;
      const report = full.report;
      if (!report) throw new Error("This investigation has no stored report.");
      setState({ status: "done", entry: { ...full, report } });
    } catch (e) {
      if (ticket === latest.current) setState({ status: "error", target: entry.target, message: errorMessage(e) });
    }
  }, []);

  return { state, run, open };
}
