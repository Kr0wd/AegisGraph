import { useState } from "react";
import type { AgentReport, GraphNode } from "../api/types";
import { AgentReportView } from "../components/AgentReportView";
import { StateMessage } from "../components/StateMessage";
import type { SubmissionState } from "../hooks/useSubmission";

interface Props {
  state: SubmissionState;
  nodes: GraphNode[]; // the graph as already loaded; nothing is added to it here
  onSubmit: (target: string) => void;
  onViewGraph: (id: string) => void;
}

/** The graph node for a submission, only if the graph already holds it. */
export function existingGraphNode(report: AgentReport, nodes: GraphNode[]): string | null {
  const { kind, target } = report.submission as { kind?: string; target?: string };
  let host = target ?? "";
  if (kind === "url") {
    try { host = new URL(host).hostname.replace(/^\[|\]$/g, ""); } catch { return null; }
  } else if (kind !== "domain" && kind !== "ip") return null;
  host = host.toLowerCase();
  return nodes.find((n) => (n.type === "domain" || n.type === "ip") && n.value === host)?.id ?? null;
}

export function Analyze({ state, nodes, onSubmit, onViewGraph }: Props) {
  const [text, setText] = useState("");
  const busy = state.status === "loading";
  return (
    <div className="stack">
      <form className="card form" noValidate onSubmit={(e) => { e.preventDefault(); if (text.trim()) onSubmit(text.trim()); }}>
        <label htmlFor="analyze-target">URL, domain, IP address or email</label>
        <div className="form-row">
          <input id="analyze-target" value={text} onChange={(e) => setText(e.target.value)} autoComplete="off" spellCheck={false}
            placeholder="https://login-update.demo.test/path" />
          <button type="submit" disabled={busy || !text.trim()}>{busy ? "Analyzing…" : "Analyze"}</button>
        </div>
      </form>
      {state.status === "idle" && (
        <StateMessage kind="empty" title="Nothing analyzed yet">
          Results show what threat-intel providers reported, kept apart from reference text and AI-generated content.
        </StateMessage>
      )}
      {state.status === "loading" && <StateMessage kind="loading" title={`Analyzing ${state.target}…`}>Provider lookups can take up to a minute.</StateMessage>}
      {state.status === "error" && <StateMessage kind="error" title="Analysis failed">{state.message}</StateMessage>}
      {state.status === "done" && (
        <AgentReportView report={state.report} graphNodeId={existingGraphNode(state.report, nodes)} onViewGraph={onViewGraph} />
      )}
    </div>
  );
}
