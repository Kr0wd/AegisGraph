import type { HistoryEntry } from "../lib/history";
import { VERDICT } from "./AgentReportView";
import { SeverityBadge } from "./SeverityBadge";

export function HistoryTable({ entries, onOpen }: { entries: HistoryEntry[]; onOpen: (e: HistoryEntry) => void }) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>When</th><th>Indicator</th><th>Analysis</th><th>Status</th><th>Risk</th><th><span className="sr-only">Open</span></th></tr></thead>
        <tbody>
          {entries.map((e) => (
            <tr key={e.id}>
              <td>{new Date(e.at).toLocaleString()}</td>
              <td className="mono">{e.target}</td>
              <td>{e.workflow}</td>
              <td>{e.status ?? ""}</td>
              <td>
                {e.verdict ? <span className={`badge ${VERDICT[e.verdict]?.cls ?? "sev-unknown"}`}>{VERDICT[e.verdict]?.label ?? e.verdict}</span>
                  : <SeverityBadge severity={e.severity ?? undefined} />}
              </td>
              <td className="actions"><button type="button" className="link" onClick={() => onOpen(e)}>Open</button></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
