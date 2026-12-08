import type { JobStatus } from "@/types/appops";

export const parseJobSteps = (stepsJson: string): string[] => {
  try {
    const value = JSON.parse(stepsJson || "[]");
    return Array.isArray(value) ? value.map(String) : [];
  } catch {
    return [];
  }
};

export const formatJobDuration = (durationMs?: number): string => {
  if (!durationMs) return "n/a";
  const seconds = Math.round(durationMs / 1000);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  return `${minutes}m ${seconds % 60}s`;
};

export interface JobRunFilterTarget {
  id: string;
  status: JobStatus;
  actionId: string;
  target: string;
  auditEventId?: string;
}

export type JobRunViewTarget = JobRunFilterTarget;

export type JobRunStatusFilter = "all" | "open" | "failed" | "closed";

export interface JobRunView {
  statusLabel: string;
  operatorCopy: string;
  auditHref: string;
  canCancel: boolean;
  terminal: boolean;
}

const statusLabels: Record<JobStatus, string> = {
  queued: "Queued",
  running: "Running",
  succeeded: "Succeeded",
  failed: "Failed",
  cancelled: "Cancelled",
};

const operatorCopyByStatus: Record<JobStatus, string> = {
  queued: "Job staat klaar. Volg progress en audit zodra uitvoering start.",
  running: "Job loopt nog. Volg progress en audit zodra post-checks beschikbaar zijn.",
  succeeded: "Job afgerond. Controleer audit en post-checks voor het volledige spoor.",
  failed: "Job mislukt. Gebruik audit en result summary voor triage.",
  cancelled: "Job geannuleerd. Er is geen verdere uitvoering gestart.",
};

export const buildJobRunView = (job: JobRunViewTarget): JobRunView => {
  const terminal = ["succeeded", "failed", "cancelled"].includes(job.status);
  const queryRef = job.auditEventId || job.id;

  return {
    statusLabel: statusLabels[job.status] || job.status,
    operatorCopy: operatorCopyByStatus[job.status] || "Jobstatus onbekend. Controleer audit voor details.",
    auditHref: `/audit?query=${encodeURIComponent(queryRef)}`,
    canCancel: !terminal,
    terminal,
  };
};

export const filterJobRuns = <T extends JobRunFilterTarget>(jobs: T[], query: string, statusFilter: JobRunStatusFilter = "all"): T[] => {
  const normalized = query.trim().toLowerCase();
  if (!normalized && statusFilter === "all") return jobs;

  return jobs.filter(job => {
    const matchesStatus = statusFilter === "all"
      || (statusFilter === "open" && ["queued", "running"].includes(job.status))
      || (statusFilter === "failed" && job.status === "failed")
      || (statusFilter === "closed" && ["succeeded", "cancelled"].includes(job.status));

    return matchesStatus && (!normalized || [
      job.id,
      job.actionId,
      job.target,
      job.auditEventId || "",
    ].some(value => value.toLowerCase().includes(normalized)));
  });
};
