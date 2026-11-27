import type { GraphNode } from "../api/types";

interface Props {
  nodes: GraphNode[];
  onInvestigate: (id: string) => void;
  onViewGraph: (id: string) => void;
}

export function IndicatorTable({ nodes, onInvestigate, onViewGraph }: Props) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Type</th><th>Indicator</th><th><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>
          {nodes.map((n) => (
            <tr key={n.id}>
              <td><span className={`dot n-${n.type}`} />{n.type}</td>
              <td className="mono">{n.value}</td>
              <td className="actions">
                <button type="button" className="link" onClick={() => onInvestigate(n.id)}>Investigate</button>
                <button type="button" className="link" onClick={() => onViewGraph(n.id)}>Graph</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}