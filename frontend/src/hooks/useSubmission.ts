import { useCallback, useRef, useState } from "react";
import { api, errorMessage } from "../api/client";
import type { AgentReport } from "../api/types";

export type SubmissionState =
  | { status: "idle" }
  | { status: "loading"; target: string }
  | { status: "error"; target: string; message: string }
  | { status: "done"; report: AgentReport };

const newKey = () => globalThis.crypto?.randomUUID?.() ?? `k-${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;

/** Runs the investigation agent for one target, or reopens a stored agent report by id. */
export function useSubmission(onDone: () => void = () => {}) {
  const [state, setState] = useState<SubmissionState>({ status: "idle" });
  const latest = useRef(0);
  const inFlight = useRef<string | null>(null);
  const attempt = useRef<{ target: string; key: string } | null>(null);

  const submit = useCallback(
    async (target: string) => {
      if (inFlight.current === target) return; // a double click must not start (or race) a second run
      // One key per target until it succeeds: a retry after a lost response returns the stored report, not a new run.
      if (attempt.current?.target !== target) attempt.current = { target, key: newKey() };
      const { key } = attempt.current;
      inFlight.current = target;
      const ticket = ++latest.current;
      setState({ status: "loading", target });
      try {
        const report = await api.submit(target, key);
        attempt.current = null;
        if (ticket !== latest.current) return; // a newer request superseded this one
        setState({ status: "done", report });
        onDone(); // the server stored it: reload history and proposals
      } catch (e) {
        if (ticket === latest.current) setState({ status: "error", target, message: errorMessage(e) });
      } finally {
        inFlight.current = null;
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
