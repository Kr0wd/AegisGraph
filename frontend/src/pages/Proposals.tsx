import { useState } from "react";
import type { Decision, Proposal, ProposalStatus } from "../api/types";
import { StateMessage } from "../components/StateMessage";
import { useProposals } from "../hooks/useProposals";

const MAX_NOTE = 500; // the API's limit
const FILTERS: { value: ProposalStatus | ""; label: string }[] = [
  { value: "", label: "All" }, { value: "draft", label: "Awaiting decision" }, { value: "approved", label: "Approved" }, { value: "rejected", label: "Rejected" },
];
const STATUS: Record<ProposalStatus, string> = { draft: "Awaiting decision", approved: "Approved", rejected: "Rejected" };
const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : "");

export function Proposals() {
  const [filter, setFilter] = useState<ProposalStatus | "">("");
  const p = useProposals(filter || undefined);
  const [open, setOpen] = useState<string | null>(null); // proposal whose details are shown
  const [pending, setPending] = useState<{ id: string; decision: Decision } | null>(null); // awaiting confirmation
  const [note, setNote] = useState("");

  const cancel = () => { setPending(null); setNote(""); };
  // Reached only from the Confirm button's click: nothing else ever calls the decision API.
  async function confirm() {
    if (!pending) return;
    const ok = await p.decide(pending.id, pending.decision, note.trim() || undefined);
    if (ok) cancel();
    await p.refresh(); // also after a 404/409/422, so the list shows the current state
  }

  return (
    <div className="stack">
      <div className="card">
        <p><strong>Records a decision only; nothing is blocked.</strong> Owner approval, not four-eyes approval.</p>
        <div className="form-row">
          <label htmlFor="proposal-filter">Show</label>
          <select id="proposal-filter" value={filter} onChange={(e) => { setFilter(e.target.value as ProposalStatus | ""); cancel(); }}>
            {FILTERS.map((f) => <option key={f.value} value={f.value}>{f.label}</option>)}
          </select>
        </div>
      </div>
      {p.actionError && <p className="banner" role="alert">{p.actionError}</p>}
      {p.state.status === "loading" && <StateMessage kind="loading" title="Loading proposals…" />}
      {p.state.status === "error" && (
        <StateMessage kind="error" title="Could not load proposals" action={<button type="button" onClick={() => void p.refresh()}>Retry</button>}>{p.state.message}</StateMessage>
      )}
      {p.state.status === "ready" && p.proposals.length === 0 && (
        <StateMessage kind="empty" title="No proposals">Draft proposals appear here after an analysis reports a malicious verdict.</StateMessage>
      )}
      {p.proposals.map((x: Proposal) => (
        <article key={x.id} className="card" aria-label={`Proposal for ${x.target}`}>
          <div className="report-head">
            <div>
              <h3 className="wrap">Recommend blocking {x.target}</h3>
              <p className="muted">Reported {x.risk_verdict.replace(/_/g, " ")}, score {x.risk_score}</p>
            </div>
            <span className="badge">{STATUS[x.status]}</span>
          </div>
          <div className="form-row">
            <button type="button" className="link" aria-expanded={open === x.id} onClick={() => setOpen(open === x.id ? null : x.id)}>
              {open === x.id ? "Hide details" : "Details"}
            </button>
            <button type="button" disabled={p.busy === x.investigation_id} onClick={() => void p.download(x.investigation_id)}>Export investigation (JSON)</button>
            {x.status === "draft" && !pending && (
              <>
                <button type="button" onClick={() => setPending({ id: x.id, decision: "approved" })}>Approve…</button>
                <button type="button" onClick={() => setPending({ id: x.id, decision: "rejected" })}>Reject…</button>
              </>
            )}
          </div>
          {open === x.id && (
            <dl className="kv">
              <div><dt>Investigation</dt><dd>{x.investigation_id}</dd></div>
              <div><dt>Evidence</dt><dd>{x.evidence_ids.join(", ")}</dd></div>
              <div><dt>Rules</dt><dd>{x.rules_version}</dd></div>
              <div><dt>Created</dt><dd>{when(x.created_at)}</dd></div>
              {x.decided_at && <div><dt>Decided</dt><dd>{when(x.decided_at)}</dd></div>}
              {x.decision_note && <div><dt>Note</dt><dd>{x.decision_note}</dd></div>}
            </dl>
          )}
          {pending?.id === x.id && (
            <div className="card warn" role="group" aria-label="Confirm decision">
              <p>
                <strong>{pending.decision === "approved" ? "Approve" : "Reject"} this proposal?</strong> This is final. It records a decision only; nothing is blocked.
              </p>
              <label htmlFor="decision-note">Note (optional)</label>
              <textarea id="decision-note" value={note} maxLength={MAX_NOTE} rows={2} onChange={(e) => setNote(e.target.value)} />
              <p className="muted">{note.length}/{MAX_NOTE}</p>
              <div className="form-row">
                <button type="button" disabled={p.busy === x.id} onClick={() => void confirm()}>
                  {pending.decision === "approved" ? "Confirm approval" : "Confirm rejection"}
                </button>
                <button type="button" className="link" disabled={p.busy === x.id} onClick={cancel}>Cancel</button>
              </div>
            </div>
          )}
        </article>
      ))}
    </div>
  );
}
