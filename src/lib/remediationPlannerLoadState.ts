import type { AiSecurityFinding, AiSecurityRecommendation, RemediationPlan, RemediationPlanCollection } from "../types/appops.ts";

type Settled<T> = PromiseSettledResult<T>;

export interface RemediationPlannerLoadInput {
  currentSelectedId: string | null;
  planResult: Settled<RemediationPlanCollection>;
  findingResult: Settled<AiSecurityFinding[]>;
  recommendationResult: Settled<AiSecurityRecommendation[]>;
}

export interface RemediationPlannerLoadState {
  plans: RemediationPlan[];
  findings: AiSecurityFinding[];
  recommendations: AiSecurityRecommendation[];
  selectedId: string | null;
  errorMessage: string | null;
}

const isRejected = <T>(result: Settled<T>): result is PromiseRejectedResult => result.status === "rejected";

export const buildRemediationPlannerLoadState = ({
  currentSelectedId,
  planResult,
  findingResult,
  recommendationResult,
}: RemediationPlannerLoadInput): RemediationPlannerLoadState => {
  const plans = planResult.status === "fulfilled" ? planResult.value.plans : [];
  const findings = findingResult.status === "fulfilled" ? findingResult.value : [];
  const recommendations = recommendationResult.status === "fulfilled" ? recommendationResult.value : [];
  const selectedStillExists = currentSelectedId && plans.some((plan) => plan.id === currentSelectedId);
  const failures = [planResult, findingResult, recommendationResult].filter(isRejected).length;

  return {
    plans,
    findings,
    recommendations,
    selectedId: selectedStillExists ? currentSelectedId : plans[0]?.id || null,
    errorMessage: failures === 0
      ? null
      : failures === 3
        ? "AI Remediation Planner laden mislukt. Probeer opnieuw of controleer backend/connectors."
        : "AI Remediation Planner deels geladen. Sommige bronnen zijn tijdelijk niet beschikbaar.",
  };
};
