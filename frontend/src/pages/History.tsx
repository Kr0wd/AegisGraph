import { HistoryTable } from "../components/HistoryTable";
import { IndicatorTable } from "../components/IndicatorTable";
import { StateMessage } from "../components/StateMessage";
import type { GraphState } from "../hooks/useGraph";
import type { HistoryState } from "../hooks/useHistory";
import type { HistoryEntry } from "../lib/history";

interface Props {
  graph: GraphState;
  history: HistoryState;
  onOpenEntry: (e: HistoryEntry) => void;
  onRetryHistory: () => void;
  onInvestigate: (id: string) => void;
  onViewGraph: (id: string) => void;
}

export function History({ graph, history, onOpenEntry, onRetryHistory, onInvestigate, onViewGraph }: Props) {
  return (
    <div className="stack">
      <section className="card">
        <div className="section-head">
          <h3>Investigation history <span className="muted">(saved to your account)</span></h3>
        </div>
        {history.status === "loading" && <StateMessage kind="loading" title="Loading history…" />}
        {history.status === "error" && (
          <StateMessage
            kind="error"
            title="Could not load history"
            action={<button type="button" className="link" onClick={onRetryHistory}>Retry</button>}
          >
            {history.message}
          </StateMessage>
        )}
        {history.status === "ready" && history.entries.length === 0 && (
          <StateMessage kind="empty" title="No investigations yet">Completed investigations appear here.</StateMessage>
        )}
        {history.status === "ready" && history.entries.length > 0 && (
          <HistoryTable entries={history.entries} onOpen={onOpenEntry} />
        )}
      </section>
      <section className="card">
        <h3>Indicators in graph</h3>
        {graph.status === "loading" && <StateMessage kind="loading" title="Loading indicators…" />}
        {graph.status === "error" && <StateMessage kind="error" title="Could not load indicators">{graph.message}</StateMessage>}
        {graph.status === "ready" && graph.data.nodes.length === 0 && (
          <StateMessage kind="empty" title="No indicators yet">Ingest indicators to see them listed here.</StateMessage>
        )}
        {graph.status === "ready" && graph.data.nodes.length > 0 && (
          <IndicatorTable nodes={graph.data.nodes} onInvestigate={onInvestigate} onViewGraph={onViewGraph} />
        )}
      </section>
    </div>
  );
}
