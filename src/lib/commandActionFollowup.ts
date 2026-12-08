import type { ActionPlan, ActionResult } from "../types/appops.ts";
import { buildActionResultFeedback, isApprovalRequiredActionResult, type ActionResultFeedbackTone } from "./actionResultStatus.ts";

export interface CommandActionFollowupLink {
  label: string;
  href: string;
}

export interface CommandActionFollowup {
  tone: ActionResultFeedbackTone;
  title: string;
  message: string;
  links: CommandActionFollowupLink[];
}

const queryHref = (base: string, query: string): string => `${base}?query=${encodeURIComponent(query)}`;

export const buildCommandActionFollowup = (
  result: ActionResult,
  plan: Pick<ActionPlan, "intent" | "target">,
): CommandActionFollowup => {
  const feedback = buildActionResultFeedback(result, {
    success: `${plan.intent} op ${plan.target} verwerkt.`,
    approval: `${plan.intent} op ${plan.target} wacht op approval.`,
    failure: `${plan.intent} op ${plan.target} kon niet worden verwerkt.`,
  });

  const approvalRequired = isApprovalRequiredActionResult(result) || result.result === "approval_requested" || Boolean(result.approvalId);
  const blocked = result.decision === "blocked" || result.result === "blocked" || result.status === "blocked";
  const missingConfig = result.status === "missing_config" || result.missing_config;

  const links: CommandActionFollowupLink[] = [];
  if (result.approvalId || approvalRequired) {
    links.push({ label: "Open approvals", href: result.approvalId ? queryHref("/approvals", result.approvalId) : "/approvals" });
  }
  if (result.jobId) {
    links.push({ label: "Open job", href: queryHref("/jobs", result.jobId) });
  }
  if (result.auditId) {
    links.push({ label: "Open audit", href: queryHref("/audit", result.auditId) });
  }
  if (missingConfig) {
    links.push({ label: "Open setup", href: "/setup?step=connectors" });
  }
  if (!links.length) {
    links.push({ label: "Open audit", href: "/audit" });
  }

  return {
    tone: blocked || missingConfig ? "error" : feedback.tone,
    title: approvalRequired
      ? "Approval handoff klaar"
      : blocked
        ? "Actie geblokkeerd"
        : missingConfig
          ? "Configuratie nodig"
          : result.success
            ? "Actie verwerkt"
            : "Actie vraagt aandacht",
    message: feedback.message,
    links,
  };
};
