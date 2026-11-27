import { useState } from "react";
import type { Workflow } from "../api/types";
import { parseTarget } from "../lib/target";

interface Props {
  busy: boolean;
  onSubmit: (id: string, workflow: Workflow) => void;
}

export function InvestigateForm({ busy, onSubmit }: Props) {
  const [text, setText] = useState("");
  const [workflow, setWorkflow] = useState<Workflow>("report");
  const [error, setError] = useState<string | null>(null);

  function submit(e: React.FormEvent) {
    e.preventDefault();
    const t = parseTarget(text);
    if (!t.ok) return setError(t.error);
    setError(null);
    onSubmit(t.id, workflow);
  }

  return (
    <form className="card form" onSubmit={submit} noValidate>
      <label htmlFor="target">URL, domain, IP, CVE or file hash</label>
      <div className="form-row">
        <input
          id="target"
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="https://login-update.demo.test/path"
          autoComplete="off"
          spellCheck={false}
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? "target-error" : undefined}
        />
        <label className="sr-only" htmlFor="workflow">Analysis type</label>
        <select id="workflow" value={workflow} onChange={(e) => setWorkflow(e.target.value as Workflow)}>
          <option value="report">Full report</option>
          <option value="triage">Triage</option>
          <option value="correlate">Correlation</option>
        </select>
        <button type="submit" disabled={busy}>{busy ? "Investigating…" : "Investigate"}</button>
      </div>
      {error && <p id="target-error" className="error-text" role="alert">{error}</p>}
    </form>
  );
}