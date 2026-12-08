import type { SafetyFinding, SafetySeverity } from "@/types/appops";

const severityRank: Record<SafetySeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export const selectTopSafetyIssue = (findings: SafetyFinding[]): SafetyFinding | null => {
  const openFindings = findings.filter((finding) => finding.status === "open");
  if (!openFindings.length) return null;

  return [...openFindings].sort((left, right) => severityRank[right.severity] - severityRank[left.severity])[0];
};
