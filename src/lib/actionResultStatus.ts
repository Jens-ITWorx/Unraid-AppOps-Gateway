import type { ActionResult } from "@/types/appops";

export const isApprovalRequiredActionResult = (result: Pick<ActionResult, "decision" | "policy_decision" | "result">): boolean => (
  result.decision === "approval_required" ||
  result.policy_decision === "approval_required" ||
  result.result === "approval_required"
);

export type ActionResultFeedbackTone = "success" | "approval" | "error";

export interface ActionResultFeedbackCopy {
  success: string;
  approval: string;
  failure: string;
}

export interface ActionResultFeedback {
  tone: ActionResultFeedbackTone;
  message: string;
}

const cleanMessage = (message?: string): string | null => {
  const trimmed = message?.trim();
  return trimmed ? trimmed : null;
};

const withReferences = (message: string, result: Pick<ActionResult, "approvalId" | "auditId" | "jobId">): string => {
  const references = [
    result.approvalId ? `Approval: ${result.approvalId}` : null,
    result.jobId ? `Job: ${result.jobId}` : null,
    result.auditId ? `Audit: ${result.auditId}` : null,
  ].filter(Boolean);

  if (!references.length) return message;
  return `${message.replace(/\.$/, "")}. ${references.join(". ")}.`;
};

export const buildActionResultFeedback = (
  result: ActionResult,
  copy: ActionResultFeedbackCopy,
): ActionResultFeedback => {
  if (isApprovalRequiredActionResult(result) || result.result === "approval_requested") {
    return {
      tone: "approval",
      message: withReferences(cleanMessage(result.message) || copy.approval, result),
    };
  }

  if (result.success) {
    return {
      tone: "success",
      message: withReferences(cleanMessage(result.message) || copy.success, result),
    };
  }

  return {
    tone: "error",
    message: withReferences(cleanMessage(result.message) || copy.failure, result),
  };
};
