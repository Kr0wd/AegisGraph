import { useState } from "react";
import { api, errorMessage } from "../api/client";
import { DEMO_INDICATORS, DEMO_RELATIONSHIPS } from "../lib/demo";

/** Loads clearly-labelled synthetic sample data through the real ingest endpoint. */
export function DemoLoader({ onLoaded }: { onLoaded: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setBusy(true);
    setError(null);
    try {
      await api.ingest(DEMO_INDICATORS, DEMO_RELATIONSHIPS);
      onLoaded();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="demo">
      <button type="button" onClick={load} disabled={busy}>
        {busy ? "Loading…" : "Load demo data"}
      </button>
      <span className="muted">Demo data: synthetic sample indicators, not real threat intelligence.</span>
      {error && <p className="error-text" role="alert">{error}</p>}
    </div>
  );
}