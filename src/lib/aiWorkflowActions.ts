import type { AiSecurityFindingStatus, AiSecurityRecommendationStatus, RemediationPlanStatus } from "@/types/appops";

export type AiFindingAction = "acknowledge" | "dismiss" | "plan";
export type AiRecommendationAction = "accept" | "snooze" | "dismiss" | "plan";
export type RemediationPlanAction = "dry_run" | "review" | "proposal" | "dismiss";

export const canRunFindingAction = (status: AiSecurityFindingStatus, action: AiFindingAction): boolean => {
  if (action === "plan") return status !== "dismissed";
  if (action === "acknowledge") return status === "open";
  if (action === "dismiss") return status !== "dismissed" && status !== "resolved";
  return false;
};

export const canRunRecommendationAction = (status: AiSecurityRecommendationStatus, action: AiRecommendationAction): boolean => {
  if (action === "plan") return status !== "dismissed";
  if (action === "snooze") return status === "open";
  if (action === "accept") return status !== "accepted" && status !== "dismissed";
  if (action === "dismiss") return status !== "dismissed";
  return false;
};

export const canRunRemediationPlanAction = (status: RemediationPlanStatus, action: RemediationPlanAction): boolean => {
  if (action === "dry_run") return status !== "dismissed";
  if (action === "review") return status === "draft";
  if (action === "proposal") return status === "reviewed";
  if (action === "dismiss") return status !== "dismissed";
  return false;
};
