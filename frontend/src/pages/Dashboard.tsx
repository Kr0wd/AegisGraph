import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { Health, Severity } from "../api/types";
import { DemoLoader } from "../components/DemoLoader";
import { HistoryTable } from "../components/HistoryTable";
import { StatCard } from "../components/StatCard";
import { StateMessage } from "../components/StateMessage";
import type { GraphState } from "../hooks/useGraph";
import type { HistoryEntry } from "../lib/history";

interface Props {
  graph: GraphState;
  history: HistoryEntry[];
  onRefreshGraph: () => void;
  onOpenEntry: (e: HistoryEntry) => void;
}

const SEVERITIES: (Severity | "none")[] = ["high", "medium", "low", "unknown", "none"];
const SEV_LABEL = { high: "High", medium: "Medium", low: "Low", unknown: "Unknown", none: "Not assessed" };

export function Dashboard({ graph, history, onRefreshGraph, onOpenEntry }: Props) {
  const [health, setHealth] = useState<Health | "down" | null>(null);
  useEffect(() => {
    api.health().then(setHealth, () => setHealth("down"));
  }, [graph]); // re-check whenever the graph reloads (initial load, Retry, demo data) so the status never goes stale

  const counts = (key: (e: HistoryEntry) => string) =>
    history.reduce<Record<string, number>>((acc, e) => ({ ...acc, [key(e)]: (acc[key(e)] ?? 0) + 1 }), {});
  const bySeverity = counts((e) => e.severity ?? "none");

  return (
    <div className="stack">
      <div className="stats">
        <StatCard
          label="API status"
          value={health === null ? "Checking…" : health === "down" ? "Unreachable" : "Online"}
          hint={health && health !== "down" ? `${health.app} (${health.env})` : undefined}
        />
        <StatCard label="Indicators in graph" value={graph.status === "ready" ? graph.data.nodes.length : "–"} />
        <StatCard label="Relationships" value={graph.status === "ready" ? graph.data.edges.length : "–"} />
        <StatCard label="Investigations run" value={history.length} hint="saved to your account" />
      </div>

      {graph.status === "loading" && <StateMessage kind="loading" title="Loading graph…" />}
      {graph.status === "error" && (
        <StateMessage kind="error" title="Could not load the graph" action={<button type="button" onClick={onRefreshGraph}>Retry</button>}>
          {graph.message}
        </StateMessage>
      )}
      {graph.status === "ready" && graph.data.nodes.length === 0 && (
        <StateMessage kind="empty" title="The graph is empty" action={<DemoLoader onLoaded={onRefreshGraph} />}>
          Ingest indicators through the API, or load clearly-labelled demo data to explore the dashboard.
        </StateMessage>
      )}

      {graph.status === "ready" && graph.data.nodes.length > 0 && (
        <section className="card">
          <h3>Indicators by type</h3>
          <ul className="bars">
            {Object.entries(counts2(graph.data.nodes.map((n) => n.type))).map(([t, c]) => (
              <li key={t}><span><span className={`dot n-${t}`} />{t}</span><b>{c}</b></li>
            ))}
          </ul>
        </section>
      )}

      <section className="card">
        <h3>Findings by risk level <span className="muted">(your saved investigations)</span></h3>
        {history.length === 0 ? (
          <p className="muted">No investigations yet. Run one from the Investigate tab.</p>
        ) : (
          <ul className="bars">
            {SEVERITIES.map((s) => (
              <li key={s}><span><span className={`badge sev-${s}`}>{SEV_LABEL[s]}</span></span><b>{bySeverity[s] ?? 0}</b></li>
            ))}
          </ul>
        )}
      </section>

      {history.length > 0 && (
        <section className="card">
          <h3>Recent investigations</h3>
          <HistoryTable entries={history.slice(0, 5)} onOpen={onOpenEntry} />
        </section>
      )}
    </div>
  );
}

function counts2(values: string[]): Record<string, number> {
  return values.reduce<Record<string, number>>((acc, v) => ({ ...acc, [v]: (acc[v] ?? 0) + 1 }), {});
}