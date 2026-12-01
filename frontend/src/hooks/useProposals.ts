import { useCallback, useEffect, useState } from "react";
import { api, errorMessage, saveBlob } from "../api/client";
import type { Decision, Proposal, ProposalStatus } from "../api/types";

export type ProposalsState =
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "ready"; proposals: Proposal[] };

/** The signed-in user's proposals. Decisions and exports are explicit user actions; nothing is applied anywhere. */
export function useProposals(filter?: ProposalStatus) {
  const [state, setState] = useState<ProposalsState>({ status: "loading" });
  const [busy, setBusy] = useState<string | null>(null); // id of the proposal or investigation being acted on
  const [actionError, setActionError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setState({ status: "ready", proposals: await api.proposals(filter) });
    } catch (e) {
      setState({ status: "error", message: errorMessage(e) });
    }
  }, [filter]);
  useEffect(() => { void refresh(); }, [refresh]);

  const act = useCallback(async <T,>(id: string, fn: () => Promise<T>): Promise<T | undefined> => {
    setBusy(id);
    setActionError(null);
    try {
      return await fn();
    } catch (e) {
      setActionError(errorMessage(e)); // e.g. 409 already decided, 422 not eligible
      return undefined;
    } finally {
      setBusy(null);
    }
  }, []);

  /** Final and owner-only. On success the stored proposal replaces the listed one. */
  const decide = useCallback(
    async (id: string, decision: Decision, note?: string) => {
      const updated = await act(id, () => api.decide(id, decision, note));
      if (updated) {
        setState((s) => s.status === "ready"
          ? { status: "ready", proposals: s.proposals.map((p) => (p.id === id ? updated : p)) }
          : s);
      }
      return updated;
    },
    [act],
  );

  /** Download an investigation's JSON export (authenticated). */
  const download = useCallback(
    async (investigationId: string) => {
      const file = await act(investigationId, () => api.exportInvestigation(investigationId));
      if (file) saveBlob(file.blob, file.filename);
      return file !== undefined;
    },
    [act],
  );

  return { state, proposals: state.status === "ready" ? state.proposals : [], busy, actionError, refresh, decide, download };
}
