import { useCallback, useState } from "react";
import { api, errorMessage } from "./api/client";
import type { Workflow } from "./api/types";
import { useGraph } from "./hooks/useGraph";
import { useHistory } from "./hooks/useHistory";
import { useInvestigation } from "./hooks/useInvestigation";
import { splitId } from "./lib/graph";
import { Dashboard } from "./pages/Dashboard";
import { GraphPage } from "./pages/GraphPage";
import { History } from "./pages/History";
import { Investigate } from "./pages/Investigate";

const TABS = ["Dashboard", "Investigate", "Graph", "History"] as const;
type Tab = (typeof TABS)[number];

export default function App() {
  const [tab, setTab] = useState<Tab>("Dashboard");
  const [focusId, setFocusId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const graph = useGraph();
  const history = useHistory();
  const investigation = useInvestigation(history.add);

  const investigate = useCallback(
    (id: string, workflow: Workflow = "report") => {
      setNotice(null);
      setTab("Investigate");
      void investigation.run(id, workflow);
    },
    [investigation],
  );
  const viewGraph = (id: string) => { setFocusId(id); setTab("Graph"); };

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
      </header>
      <main>
        {notice && <p className="banner" role="alert">{notice}</p>}
        {tab === "Dashboard" && (
          <Dashboard
            graph={graph.state}
            history={history.entries}
            onRefreshGraph={graph.refresh}
            onOpenEntry={(e) => { investigation.open(e); setTab("Investigate"); }}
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
        {tab === "Graph" && (
          <GraphPage graph={graph.state} selectedId={focusId} onSelect={setFocusId} onInvestigate={investigate} onRefresh={graph.refresh} />
        )}
        {tab === "History" && (
          <History
            graph={graph.state}
            history={history.entries}
            onOpenEntry={(e) => { investigation.open(e); setTab("Investigate"); }}
            onClear={history.clear}
            onInvestigate={investigate}
            onViewGraph={viewGraph}
          />
        )}
      </main>
    </div>
  );
}