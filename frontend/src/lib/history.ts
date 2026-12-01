import type { InvestigationDetail, InvestigationReport, InvestigationSummary, Severity, Verdict } from "../api/types";

/** One row of investigation history. `report` is present once the full report has been fetched or just produced. */
export interface HistoryEntry {
  id: string;
  at: string; // ISO timestamp
  workflow: string;
  target: string;
  severity: Severity | null;
  status?: string; // from the server list: pending, completed or failed
  verdict?: Verdict | null; // agent investigations only
  report?: InvestigationReport;
}

/** An entry whose full report is in hand. */
export type ReportEntry = HistoryEntry & { report: InvestigationReport };

export const fromSummary = (s: InvestigationSummary): HistoryEntry => ({
  id: s.id, at: s.at, workflow: s.workflow ?? "report", target: `${s.kind}:${s.target}`, severity: s.severity,
  ...(s.status ? { status: s.status } : {}), ...(s.verdict ? { verdict: s.verdict } : {}),
});

export const fromDetail = (d: InvestigationDetail): HistoryEntry => ({
  ...fromSummary(d), ...(d.report ? { report: d.report } : {}),
});

/** An entry for a report just returned by /investigate; `savedId` is the server id when it was stored. */
export const fromReport = (workflow: string, report: InvestigationReport, savedId?: string): ReportEntry => ({
  id: savedId ?? `unsaved-${Date.now()}`,
  at: new Date().toISOString(),
  workflow,
  target: report.observed.indicator,
  severity: report.assessment?.severity ?? null,
  report,
});
