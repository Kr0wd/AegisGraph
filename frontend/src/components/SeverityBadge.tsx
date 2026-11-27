import type { Severity } from "../api/types";

const LABEL: Record<Severity, string> = {
  high: "High risk",
  medium: "Medium risk",
  low: "Low risk",
  unknown: "Unknown risk",
};

export function SeverityBadge({ severity }: { severity?: Severity | null }) {
  const key = severity ?? "none";
  return <span className={`badge sev-${key}`}>{severity ? LABEL[severity] : "Not assessed"}</span>;
}