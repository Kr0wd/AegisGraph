export type Severity = "low" | "medium" | "high" | "unknown";

export interface Evidence { id: string; source: string; relation: string; target: string }
export interface RelatedNode { type: string; value: string; hops: number }

/** Facts read from the graph. */
export interface Observed {
  origin: "graph";
  indicator: string;
  in_graph: boolean;
  details: Record<string, unknown>;
  related: RelatedNode[];
  evidence: Evidence[];
}

/** Model-generated conclusions. */
export interface Assessment {
  origin: "ai";
  severity: Severity;
  summary: string;
  rationale: string;
  recommended_actions: string[];
  cited_evidence: string[];
}

export interface InvestigationReport {
  workflow: string;
  observed: Observed;
  assessment: Assessment | null;
  gaps: string[];
}

export type Workflow = "report" | "triage" | "correlate";
export interface InvestigateResponse { workflow: string; reports: InvestigationReport[] }

export interface GraphNode { id: string; type: string; value: string }
export interface GraphEdge { source: string; relation: string; target: string }
export interface GraphSnapshot { nodes: GraphNode[]; edges: GraphEdge[] }

export interface IngestResult {
  indicators_added: number;
  indicators_duplicate: number;
  indicators_rejected: { index: number; error: string }[];
  relationships_added: number;
  relationships_rejected: { index: number; error: string }[];
}

export interface Health { status: string; app: string; env: string }