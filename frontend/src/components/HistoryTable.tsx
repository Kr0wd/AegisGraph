import type { HistoryEntry } from "../lib/history";
import { SeverityBadge } from "./SeverityBadge";

export function HistoryTable({ entries, onOpen }: { entries: HistoryEntry[]; onOpen: (e: HistoryEntry) => void }) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>When</th><th>Indicator</th><th>Analysis</th><th>Risk</th><th><span className="sr-only">Open</span></th></tr></thead>
        <tbody>
          {entries.map((e) => (
            <tr key={e.id}>
              <td>{new Date(e.at).toLocaleString()}</td>
              <td className="mono">{e.target}</td>
              <td>{e.workflow}</td>
              <td><SeverityBadge severity={e.report.assessment?.severity} /></td>
              <td className="actions"><button type="button" className="link" onClick={() => onOpen(e)}>Open</button></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}