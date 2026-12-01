import { useCallback, useRef, useState } from "react";
import { api, errorMessage } from "../api/client";
import type { AgentReport } from "../api/types";

export type SubmissionState =
  | { status: "idle" }
  | { status: "loading"; target: string }
  | { status: "error"; target: string; message: string }
  | { status: "done"; report: AgentReport };

/** Runs the investigation agent for one target, or reopens a stored agent report by id. */
export function useSubmission(onDone: () => void = () => {}) {
  const [state, setState] = useState<SubmissionState>({ status: "idle" });
  const latest = useRef(0);

  const submit = useCallback(
    async (target: string) => {
      const ticket = ++latest.current;
      setState({ status: "loading", target });
      try {
        const report = await api.submit(target);
        if (ticket !== latest.current) return; // a newer request superseded this one
        setState({ status: "done", report });
        onDone(); // the server stored it: reload history and proposals
      } catch (e) {
        if (ticket === latest.current) setState({ status: "error", target, message: errorMessage(e) });
      }
    },
    [onDone],
  );

  const open = useCallback(async (id: string) => {
    const ticket = ++latest.current;
    setState({ status: "loading", target: id });
    try {
      const { report } = await api.submission(id);
      if (ticket !== latest.current) return;
      if (!report || !("risk" in report)) throw new Error("This investigation has no stored agent report.");
      setState({ status: "done", report });
    } catch (e) {
      if (ticket === latest.current) setState({ status: "error", target: id, message: errorMessage(e) });
    }
  }, []);

  return { state, submit, open };
}
