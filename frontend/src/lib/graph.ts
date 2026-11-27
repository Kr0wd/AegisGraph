import type { GraphEdge, GraphNode, InvestigationReport } from "../api/types";

export const splitId = (id: string): { type: string; value: string } => {
  const i = id.indexOf(":");
  return { type: id.slice(0, i), value: id.slice(i + 1) };
};

/** The neighbourhood a report observed, as graph nodes + edges (for the mini graph). */
export function reportToGraph(report: InvestigationReport): { nodes: GraphNode[]; edges: GraphEdge[] } {
  const { observed } = report;
  const ids = [observed.indicator, ...observed.related.map((r) => `${r.type}:${r.value}`)];
  return {
    nodes: ids.map((id) => ({ id, ...splitId(id) })),
    edges: observed.evidence.map((e) => ({ source: e.source, relation: e.relation, target: e.target })),
  };
}