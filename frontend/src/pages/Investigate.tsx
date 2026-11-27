import { ReportView } from "../components/ReportView";
import { InvestigateForm } from "../components/InvestigateForm";
import { StateMessage } from "../components/StateMessage";
import type { Workflow } from "../api/types";
import type { InvestigationState } from "../hooks/useInvestigation";

interface Props {
  state: InvestigationState;
  onRun: (id: string, workflow: Workflow) => void;
  onAddToGraph: (id: string) => void;
  onSelectNode: (id: string) => void;
  onViewGraph: (id: string) => void;
}

export function Investigate({ state, onRun, onAddToGraph, onSelectNode, onViewGraph }: Props) {
  const busy = state.status === "loading";
  return (
    <div className="stack">
      <InvestigateForm busy={busy} onSubmit={onRun} />
      {state.status === "idle" && (
        <StateMessage kind="empty" title="No investigation yet">
          Enter a domain, URL, IP, CVE or file hash. Results show observed graph data separately from the AI assessment.
        </StateMessage>
      )}
      {state.status === "loading" && <StateMessage kind="loading" title={`Investigating ${state.target}…`}>The AI step can take a little while.</StateMessage>}
      {state.status === "error" && (
        <StateMessage kind="error" title={`Investigation of ${state.target} failed`}>{state.message}</StateMessage>
      )}
      {state.status === "done" && (
        <ReportView
          report={state.entry.report}
          busy={busy}
          onAddToGraph={onAddToGraph}
          onSelectNode={onSelectNode}
          onViewGraph={onViewGraph}
        />
      )}
    </div>
  );
}