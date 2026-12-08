import type { ActionPlan } from "@/types/appops";

export type CommandPreflightRequest = {
  action: string;
  target: string;
  source: ActionPlan["source"];
};

export const buildCommandPreflightRequest = (plan: ActionPlan): CommandPreflightRequest => ({
  action: plan.intent,
  target: plan.target,
  source: plan.source,
});
