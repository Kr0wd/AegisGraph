export type Verdict = "reported_malicious" | "suspicious" | "no_listing_found" | "unknown"; // deliberately no "safe"
export type Severity ="low" | "medium" | "high" | "unknown";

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
export interface InvestigateResponse { workflow: string; reports: InvestigationReport[]; saved_ids?: string[] }

export interface InvestigationSummary {
  id: string;
  at: string; // ISO timestamp
  workflow: string | null;
  kind: string;
  target: string;
  status?: string; // pending, completed or failed
  severity: Severity | null;
  verdict?: Verdict | null; // risk-engine verdict; only agent investigations have one
}
export interface InvestigationDetail extends InvestigationSummary { status: string; report: InvestigationReport | null }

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

// ---- investigation agent (POST /api/submissions) and proposals; mirrors the backend models ----

export type EvidenceKind = "verified_intel" | "observation" | "model_prediction" | "knowledge" | "llm_inference";
export interface EvidenceItem {
  kind: EvidenceKind;
  name: string;
  value: boolean | number | string;
  source: string;
  version: string;
  // Provenance (Phase 14c); absent or null on reports stored earlier. Null means "not recorded", never a guess.
  provider?: string | null;
  origin?: "live" | "cached" | "mock" | "local" | null;
  retrieved_at?: string | null;
  observed_at?: string | null;
  excerpt?: string | null; // bounded raw text; excerpt_sha256 hashes the WHOLE raw text
  excerpt_sha256?: string | null;
  fingerprint?: string;
}
export type Freshness = "fresh" | "stale" | "undated";
export interface CitedEvidence { id: string; item: EvidenceItem; freshness?: Freshness } // id: E1, E2, ...
export interface EvidenceSummary {
  collected: number;
  unique: number;
  duplicates_merged: number;
  malformed_dropped: number;
  by_kind: Record<string, number>;
  fresh: number;
  stale: number;
  undated: number;
  prompt_limit: number;
  prompt_omitted: number;
  truncated: boolean;
}

export interface RiskContribution { rule: string; provider: string | null; evidence_ids: string[]; points: number; reason: string }
export interface RiskAssessment {
  rules_version: string;
  policy: string;
  score: number;
  level: "high" | "medium" | "low" | "unknown";
  verdict: Verdict;
  confidence: "high" | "medium" | "low" | "none";
  conflicting: boolean;
  summary: string;
  contributions: RiskContribution[];
  not_checked: Record<string, string>;
  considered: Record<string, number>;
}

export interface AgentNarrative { origin: "ai"; summary: string; rationale: string; cited_evidence: string[] }
export interface ProposalDraft {
  action: "block_recommendation";
  target: string;
  evidence_ids: string[];
  status: "draft";
  id: string | null;
}
export interface AgentReport {
  run_id: string;
  status: "awaiting_review" | "completed";
  risk: RiskAssessment;
  submission: Record<string, unknown>; // kind, redacted target, host class, flags
  evidence: CitedEvidence[];
  evidence_summary?: EvidenceSummary | null; // absent on reports stored before Phase 14c
  narrative: AgentNarrative | null;
  proposals: ProposalDraft[];
  gaps: string[];
  tool_calls: string[];
}
export interface AgentInvestigationDetail extends Omit<InvestigationDetail, "report"> { report: AgentReport | null }

export type ProposalStatus = "draft" | "approved" | "rejected";
export type Decision = "approved" | "rejected";
export interface Proposal {
  id: string;
  investigation_id: string;
  action: string;
  target: string;
  evidence_ids: string[];
  risk_verdict: string;
  risk_score: number;
  rules_version: string;
  status: ProposalStatus;
  created_at: string;
  decided_at: string | null;
  decision_note: string | null;
}
