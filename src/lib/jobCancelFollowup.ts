import type { ActionResult, JobRun } from "../types/appops.ts";

export interface JobCancelFollowupLink {
  label: string;
  href: string;
}

export interface JobCancelFollowup {
  tone: "success" | "error" | "warning";
  title: string;
  message: string;
  links: JobCancelFollowupLink[];
}

const queryHref = (base: string, query: string): string => `${base}?query=${encodeURIComponent(query)}`;

export const buildJobCancelFollowup = (
  job: Pick<JobRun, "id" | "actionId" | "target" | "auditEventId">,
  result?: Pick<ActionResult, "success" | "result" | "message" | "auditId" | "jobId">,
): JobCancelFollowup => {
  const succeeded = Boolean(result?.success || result?.result === "success");
  const jobRef = result?.jobId || job.id;
  const auditRef = result?.auditId || job.auditEventId || job.id;
  const baseMessage = result?.message || (succeeded
    ? "Cancel request is verwerkt."
    : "Cancel request kon niet worden verwerkt.");

  return {
    tone: succeeded ? "success" : "error",
    title: succeeded ? "Cancel aangevraagd" : "Cancel niet uitgevoerd",
    message: succeeded
      ? `${baseMessage} AppOps annuleert alleen de queued/running jobstate; er wordt geen externe rollback of connector-mutatie uitgevoerd.`
      : `${baseMessage} Controleer de job en audit voordat je opnieuw probeert.`,
    links: [
      { label: "Open job", href: queryHref("/jobs", jobRef) },
      { label: "Open audit", href: queryHref("/audit", auditRef) },
    ],
  };
};
