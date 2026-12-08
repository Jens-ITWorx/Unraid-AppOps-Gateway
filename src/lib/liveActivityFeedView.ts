import type { AuditEvent, JobRun, Status } from "@/types/appops";
import { formatOperatorError } from "./operatorError";

export type LiveActivityFeedTone = "success" | "warning" | "error" | "info";

export interface LiveActivityFeedRow {
  id: string;
  kind: "audit" | "job";
  title: string;
  subtitle: string;
  timestamp: string;
  tone: LiveActivityFeedTone;
  href: string;
  progress?: number;
}

export interface LiveActivityFeedView {
  rows: LiveActivityFeedRow[];
  emptyTitle: string;
  emptyMessage: string;
  partialWarning: string | null;
}

export interface LiveActivityFeedInput {
  audits: AuditEvent[];
  jobs: JobRun[];
  auditError?: string | null;
  jobsError?: string | null;
  limit?: number;
}

const statusTone = (status: Status | JobRun["status"]): LiveActivityFeedTone => {
  if (status === "success" || status === "succeeded") return "success";
  if (status === "failed" || status === "blocked" || status === "critical" || status === "unhealthy") return "error";
  if (status === "running" || status === "queued" || status === "warning" || status === "missing_config") return "warning";
  return "info";
};

const rowTime = (value: string): number => {
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : 0;
};

const subject = (action: string, target: string): string => {
  const cleanAction = action || "unknown";
  const cleanTarget = target || "unknown";
  return `${cleanAction} on ${cleanTarget}`;
};

const formatSourceError = (source: "Audit" | "Jobs", error: string): string => {
  const formatted = formatOperatorError(error, `${source} laden mislukt.`);
  if (formatted.includes("geen geldige API-respons")) {
    return `${source} laden mislukt: backendbron reageerde niet met geldige API-data.`;
  }
  return `${source} laden mislukt: ${formatted}`;
};

export const buildLiveActivityFeedView = ({
  audits,
  jobs,
  auditError,
  jobsError,
  limit = 8,
}: LiveActivityFeedInput): LiveActivityFeedView => {
  const auditRows: LiveActivityFeedRow[] = audits.map((event) => ({
    id: `audit-${event.id}`,
    kind: "audit",
    title: `Audit ${event.result}`,
    subtitle: subject(event.action, event.target),
    timestamp: event.time,
    tone: statusTone(event.result),
    href: `/audit?query=${encodeURIComponent(event.id)}`,
  }));

  const jobRows: LiveActivityFeedRow[] = jobs.map((job) => ({
    id: `job-${job.id}`,
    kind: "job",
    title: `Job ${job.status}`,
    subtitle: subject(job.actionId, job.target),
    timestamp: job.startedAt || job.finishedAt || "",
    tone: statusTone(job.status),
    href: `/jobs?query=${encodeURIComponent(job.id)}`,
    progress: job.progress,
  }));

  const rows = [...auditRows, ...jobRows]
    .sort((left, right) => rowTime(right.timestamp) - rowTime(left.timestamp))
    .slice(0, Math.max(1, limit));

  const errors = [
    auditError ? formatSourceError("Audit", auditError) : null,
    jobsError ? formatSourceError("Jobs", jobsError) : null,
  ].filter((item): item is string => Boolean(item));

  return {
    rows,
    emptyTitle: "Geen live activiteit",
    emptyMessage: errors.length
      ? errors.join(" ")
      : "Er zijn nog geen audit-events of jobs ontvangen. Nieuwe operatoracties verschijnen hier zodra ze live geregistreerd worden.",
    partialWarning: rows.length > 0 && errors.length ? errors.join(" ") : null,
  };
};
