import type { AgentReport, EvidenceKind, Verdict } from "../api/types";

// Wording only: the verdict itself always comes from the backend risk engine. There is deliberately no "safe".
export const VERDICT: Record<Verdict, { label: string; cls: string }> = {
  reported_malicious: { label: "Reported malicious by threat-intel providers", cls: "sev-high" },
  suspicious: { label: "Reported suspicious", cls: "sev-medium" },
  no_listing_found: { label: "No listing found in the sources checked (not a safety verdict)", cls: "sev-unknown" },
  unknown: { label: "Unknown: could not be assessed", cls: "sev-unknown" },
};

const GROUPS: { kind: EvidenceKind; title: string; note: string; factual: boolean }[] = [
  { kind: "verified_intel", title: "Reported by threat-intel providers", note: "Each item names the provider that reported it.", factual: true },
  { kind: "observation", title: "Measured by AegisGraph", note: "Properties observed in the submitted text itself.", factual: true },
  { kind: "model_prediction", title: "Model predictions", note: "Estimates, not facts.", factual: false },
  { kind: "knowledge", title: "Reference knowledge", note: "General background text. It says nothing about whether this indicator is malicious.", factual: false },
  { kind: "llm_inference", title: "AI-generated", note: "Opinion written by a language model. Not evidence.", factual: false },
];

export function AgentReportView({ report, graphNodeId, onViewGraph }: {
  report: AgentReport;
  graphNodeId?: string | null;
  onViewGraph?: (id: string) => void;
}) {
  const { risk } = report;
  const v = VERDICT[risk.verdict] ?? VERDICT.unknown;
  const target = String(report.submission.target ?? "");
  return (
    <div className="report">
      <section className="card" aria-label="Risk assessment">
        <div className="report-head">
          <div>
            <h2 className="wrap">{target}</h2>
            <p className="muted">Assessed by rules {risk.rules_version}; the verdict is computed by the server from provider reports only.</p>
          </div>
          <span className={`badge ${v.cls}`}>{v.label}</span>
        </div>
        <dl className="kv">
          <div><dt>Level</dt><dd>{risk.level}</dd></div>
          <div><dt>Score</dt><dd>{risk.score}</dd></div>
          <div><dt>Confidence</dt><dd>{risk.confidence}</dd></div>
        </dl>
        {risk.conflicting && <p className="error-text">Sources disagree: one provider listed it and another did not.</p>}
        <p>{risk.summary}</p>
        {graphNodeId && onViewGraph && (
          <button type="button" className="link" onClick={() => onViewGraph(graphNodeId)}>View {graphNodeId} in the graph</button>
        )}
      </section>

      <section className="card" aria-label="Score contributions">
        <h3>Score contributions</h3>
        {risk.contributions.length === 0 ? <p className="muted">No rule added to the score.</p> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Rule</th><th>Reported by</th><th>Points</th><th>Reason</th><th>Evidence</th></tr></thead>
              <tbody>
                {risk.contributions.map((c, i) => (
                  <tr key={i}>
                    <td>{c.rule}</td><td>{c.provider ?? "several providers"}</td><td>{c.points}</td><td>{c.reason}</td>
                    <td>{c.evidence_ids.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <h3>Not checked</h3>
        {Object.keys(risk.not_checked).length === 0 ? <p className="muted">No source was reported as unchecked.</p> : (
          <ul className="evidence">
            {Object.entries(risk.not_checked).map(([provider, why]) => <li key={provider}><strong>{provider}</strong> {why}</li>)}
          </ul>
        )}
      </section>

      <section className="card" aria-label="Evidence">
        <h3>Evidence</h3>
        {report.evidence.length === 0 && <p className="muted">No evidence was collected.</p>}
        {report.evidence_summary && (
          <>
            <p className="muted">
              {report.evidence_summary.unique} unique of {report.evidence_summary.collected} collected
              {report.evidence_summary.duplicates_merged > 0 && `, ${report.evidence_summary.duplicates_merged} duplicate(s) merged`}
              {report.evidence_summary.malformed_dropped > 0 && `, ${report.evidence_summary.malformed_dropped} malformed dropped`}
              {`. Freshness: ${report.evidence_summary.fresh} recent, ${report.evidence_summary.stale} stale, ${report.evidence_summary.undated} undated.`}
            </p>
            {report.evidence_summary.truncated && (
              <p role="alert" className="tag tag-ai">
                Evidence truncated for the AI: it saw {report.evidence_summary.prompt_limit} items and{" "}
                {report.evidence_summary.prompt_omitted} more were not shown to it. The list below is complete.
              </p>
            )}
          </>
        )}
        {GROUPS.map((g) => {
          const items = report.evidence.filter((e) => e.item.kind === g.kind);
          if (items.length === 0) return null;
          return (
            <div key={g.kind} data-kind={g.kind}>
              <h4>
                {g.title}
                {!g.factual && <span className="tag tag-ai">not factual evidence</span>}
              </h4>
              <p className="muted">{g.note}</p>
              <ul className="evidence">
                {items.map((e) => (
                  <li key={e.id}>
                    <strong>{e.id}</strong> <em>{e.item.name}</em> <span>{String(e.item.value)}</span>
                    <span className="muted">{e.item.source} {e.item.version}</span>
                    {e.item.origin && <span className="muted"> via {e.item.origin}</span>}
                    {e.item.retrieved_at && <span className="muted"> retrieved {e.item.retrieved_at}</span>}
                    {e.item.observed_at && <span className="muted"> observed {e.item.observed_at}</span>}
                    {e.freshness === "stale" && <span className="tag tag-ai">stale: older than 7 days</span>}
                    {e.item.excerpt && (
                      <details>
                        <summary>Raw excerpt</summary>
                        <pre>{e.item.excerpt}</pre>
                        <span className="muted">sha256 of full source: {e.item.excerpt_sha256}</span>
                      </details>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </section>

      <section className="card ai" aria-label="AI narrative">
        <h3>AI narrative <span className="tag tag-ai">AI-generated</span></h3>
        {report.narrative ? (
          <>
            <p>{report.narrative.summary}</p>
            <p>{report.narrative.rationale}</p>
            {report.narrative.cited_evidence.length > 0 && <p className="muted">Cites {report.narrative.cited_evidence.join(", ")}</p>}
            <p className="muted">An explanation only. It cannot change the verdict above.</p>
          </>
        ) : <p className="muted">No AI narrative for this investigation.</p>}
      </section>

      <section className="card warn" aria-label="Gaps">
        <h3>Gaps</h3>
        {report.gaps.length === 0 ? <p className="muted">No gaps were recorded.</p> : (
          <ul className="evidence">{report.gaps.map((g, i) => <li key={i}>{g}</li>)}</ul>
        )}
      </section>
    </div>
  );
}
