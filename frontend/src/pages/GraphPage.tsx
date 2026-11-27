import { DemoLoader } from "../components/DemoLoader";
import { GraphView } from "../components/GraphView";
import { StateMessage } from "../components/StateMessage";
import type { GraphState } from "../hooks/useGraph";

interface Props {
  graph: GraphState;
  selectedId: string | null;
  onSelect: (id: string) => void;
  onInvestigate: (id: string) => void;
  onRefresh: () => void;
}

export function GraphPage({ graph, selectedId, onSelect, onInvestigate, onRefresh }: Props) {
  if (graph.status === "loading") return <StateMessage kind="loading" title="Loading graph…" />;
  if (graph.status === "error") {
    return (
      <StateMessage kind="error" title="Could not load the graph" action={<button type="button" onClick={onRefresh}>Retry</button>}>
        {graph.message}
      </StateMessage>
    );
  }
  const { nodes, edges } = graph.data;
  if (nodes.length === 0) {
    return (
      <StateMessage kind="empty" title="Nothing to draw yet" action={<DemoLoader onLoaded={onRefresh} />}>
        The graph has no indicators.
      </StateMessage>
    );
  }
  const selected = nodes.find((n) => n.id === selectedId);
  const rels = edges.filter((e) => e.source === selectedId || e.target === selectedId);
  return (
    <div className="graph-page">
      <div className="card">
        <GraphView nodes={nodes} edges={edges} selectedId={selectedId} onSelect={onSelect} />
        <p className="muted">Hover or focus a node to highlight its links. Drag nodes to rearrange.</p>
      </div>
      <aside className="card" aria-live="polite">
        {selected ? (
          <>
            <h3>{selected.type}</h3>
            <p className="mono wrap">{selected.value}</p>
            <h4>Relationships</h4>
            {rels.length === 0 ? <p className="muted">None recorded.</p> : (
              <ul className="plain">
                {rels.map((e, i) => (
                  <li key={i}>{e.source === selected.id ? `${e.relation.replace(/_/g, " ")} → ${e.target}` : `${e.source} → ${e.relation.replace(/_/g, " ")}`}</li>
                ))}
              </ul>
            )}
            <button type="button" onClick={() => onInvestigate(selected.id)}>Investigate</button>
          </>
        ) : (
          <p className="muted">Select a node to see its details.</p>
        )}
      </aside>
    </div>
  );
}