import { useCallback, useEffect, useState } from "react";
import { api, clearToken, errorMessage, getToken, setToken, setUnauthorizedHandler } from "./api/client";
import type { Workflow } from "./api/types";
import { TokenForm } from "./components/TokenForm";
import { useGraph } from "./hooks/useGraph";
import { useHistory } from "./hooks/useHistory";
import { useInvestigation } from "./hooks/useInvestigation";
import { useSubmission } from "./hooks/useSubmission";
import { splitId } from "./lib/graph";
import type { HistoryEntry } from "./lib/history";
import { Analyze } from "./pages/Analyze";
import { Dashboard } from "./pages/Dashboard";
import { GraphPage } from "./pages/GraphPage";
import { History } from "./pages/History";
import { Investigate } from "./pages/Investigate";
import { Proposals } from "./pages/Proposals";

const TABS = ["Dashboard", "Investigate", "Analyze", "Proposals", "Graph", "History"] as const;
type Tab = (typeof TABS)[number];

export default function App() {
  const [tab, setTab] = useState<Tab>("Dashboard");
  const [focusId, setFocusId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [signedIn, setSignedIn] = useState(() => getToken() !== null);
  const [auth, setAuth] = useState<{ needsToken: boolean; rejected: boolean }>({ needsToken: false, rejected: false });
  const graph = useGraph();
  const history = useHistory();
  const investigation = useInvestigation(history.refresh);
  const submission = useSubmission(history.refresh);

  useEffect(() => {
    // Any 401 means "no token or a bad one": ask for a token. `rejected` is true when one had been sent.
    setUnauthorizedHandler(() => setAuth({ needsToken: true, rejected: getToken() !== null }));
    return () => setUnauthorizedHandler(null);
  }, []);

  function signIn(token: string) {
    setToken(token);
    setSignedIn(true);
    setAuth({ needsToken: false, rejected: false });
    void graph.refresh();
    void history.refresh();
  }
  function signOut() {
    // Revoke the token on the server first (it needs the header), best effort: forgetting it locally must not depend on it.
    void api.revokeCurrentToken().catch(() => undefined);
    clearToken();
    setSignedIn(false);
    setAuth({ needsToken: true, rejected: false });
  }

  const investigate = useCallback(
    (id: string, workflow: Workflow = "report") => {
      setNotice(null);
      setTab("Investigate");
      void investigation.run(id, workflow);
    },
    [investigation],
  );
  const viewGraph = (id: string) => { setFocusId(id); setTab("Graph"); };
  // Agent investigations open in Analyze (their report has a different shape); legacy ones in Investigate.
  const openEntry = (e: HistoryEntry) => {
    if (e.workflow === "agent") { void submission.open(e.id); setTab("Analyze"); }
    else { void investigation.open(e); setTab("Investigate"); }
  };

  async function addToGraph(id: string) {
    const { type, value } = splitId(id);
    try {
      await api.ingest([{ type, value }]);
      await graph.refresh();
      investigate(id);
    } catch (e) {
      setNotice(`Could not add ${id} to the graph: ${errorMessage(e)}`);
    }
  }

  if (auth.needsToken) {
    return (
      <div className="app">
        <main><TokenForm rejected={auth.rejected} onSubmit={signIn} /></main>
      </div>
    );
  }

  return (
    <div className="app">
      <header className="topbar">
        <h1>AegisGraph <span className="muted">threat investigation</span></h1>
        <nav aria-label="Main">
          {TABS.map((t) => (
            <button key={t} type="button" className={t === tab ? "tab active" : "tab"} aria-current={t === tab ? "page" : undefined} onClick={() => setTab(t)}>
              {t}
            </button>
          ))}
        </nav>
        {signedIn && <button type="button" className="link" onClick={signOut}>Sign out</button>}
      </header>
      <main>
        {notice && <p className="banner" role="alert">{notice}</p>}
        {tab === "Dashboard" && (
          <Dashboard
            graph={graph.state}
            history={history.entries}
            onRefreshGraph={graph.refresh}
            onOpenEntry={openEntry}
          />
        )}
        {tab === "Investigate" && (
          <Investigate
            state={investigation.state}
            onRun={investigate}
            onAddToGraph={addToGraph}
            onSelectNode={viewGraph}
            onViewGraph={viewGraph}
          />
        )}
        {tab === "Analyze" && (
          <Analyze
            state={submission.state}
            nodes={graph.state.status === "ready" ? graph.state.data.nodes : []}
            onSubmit={(t) => void submission.submit(t)}
            onViewGraph={viewGraph}
          />
        )}
        {tab === "Proposals" && <Proposals />}
        {tab === "Graph" && (
          <GraphPage graph={graph.state} selectedId={focusId} onSelect={setFocusId} onInvestigate={investigate} onRefresh={graph.refresh} />
        )}
        {tab === "History" && (
          <History
            graph={graph.state}
            history={history.state}
            onOpenEntry={openEntry}
            onRetryHistory={history.refresh}
            onInvestigate={investigate}
            onViewGraph={viewGraph}
          />
        )}
      </main>
    </div>
  );
}