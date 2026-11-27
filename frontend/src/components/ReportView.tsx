import type { InvestigationReport } from "../api/types";
import { reportToGraph, splitId } from "../lib/graph";
import { GraphView } from "./GraphView";
import { SeverityBadge } from "./SeverityBadge";

interface Props {
  report: InvestigationReport;
  busy?: boolean;
  onAddToGraph: (id: string) => void;
  onSelectNode: (id: string) => void;
  onViewGraph: (id: string) => void;
}

const show = (v: unknown) => (Array.isArray(v) ? v.join(", ") || "none" : String(v));

export function ReportView({ report, busy, onAddToGraph, onSelectNode, onViewGraph }: Props) {
  const { observed, assessment, gaps } = report;
  const cited = new Set(assessment?.cited_evidence ?? []);
  const graph = reportToGraph(report);

  return (
    <article className="report" aria-label={`Investigation of ${observed.indicator}`}>
      <header className="report-head">
        <div>
          <h2>{observed.indicator}</h2>
          <span className="muted">{report.workflow} analysis</span>
        </div>
        <SeverityBadge severity={assessment?.severity} />
      </header>

      {!observed.in_graph ? (
        <section className="card">
          <h3>Not in the graph</h3>
          <p>This indicator has no recorded data, so nothing was assessed. Add it to the graph to start tracking it.</p>
          <button type="button" disabled={busy} onClick={() => onAddToGraph(observed.indicator)}>
            Add to graph and investigate
          </button>
        </section>
      ) : (
        <>
          <section className="card" aria-labelledby="observed-h">
            <h3 id="observed-h">Observed data <span className="tag tag-graph">From graph</span></h3>
            <dl className="kv">
              {Object.entries(observed.details).map(([k, v]) => (
                <div key={k}><dt>{k}</dt><dd>{show(v)}</dd></div>
              ))}
            </dl>
            <h4>Evidence</h4>
            {observed.evidence.length === 0 ? (
              <p className="muted">No relationships are recorded for this indicator.</p>
            ) : (
              <ul className="evidence">
                {observed.evidence.map((e) => (
                  <li key={e.id} className={cited.has(e.id) ? "cited" : undefined}>
                    <code>{e.id}</code>
                    <span>{e.source} <em>{e.relation.replace(/_/g, " ")}</em> {e.target}</span>
                    {cited.has(e.id) && <span className="tag tag-ai">cited by AI</span>}
                  </li>
                ))}
              </ul>
            )}
            {graph.nodes.length > 1 && (
              <>
                <h4>Relationship graph</h4>
                <GraphView compact nodes={graph.nodes} edges={graph.edges} selectedId={observed.indicator} onSelect={onSelectNode} />
                <button type="button" className="link" onClick={() => onViewGraph(observed.indicator)}>Open in full graph</button>
              </>
            )}
          </section>

          <section className="card ai" aria-labelledby="ai-h">
            <h3 id="ai-h">AI assessment <span className="tag tag-ai">AI-generated, verify against observed data</span></h3>
            {assessment ? (
              <>
                <p>{assessment.summary}</p>
                <h4>Rationale</h4>
                <p>{assessment.rationale}</p>
                {assessment.recommended_actions.length > 0 && (
                  <>
                    <h4>Recommended actions</h4>
                    <ul>{assessment.recommended_actions.map((a, i) => <li key={i}>{a}</li>)}</ul>
                  </>
                )}
              </>
            ) : (
              <p className="muted">No AI assessment is available for this investigation. The observed data above is still valid.</p>
            )}
          </section>
        </>
      )}

      {gaps.length > 0 && (
        <section className="card warn" aria-labelledby="gaps-h">
          <h3 id="gaps-h">Data gaps and failures</h3>
          <ul>{gaps.map((g, i) => <li key={i}>{g}</li>)}</ul>
        </section>
      )}
    </article>
  );
}

export { splitId };