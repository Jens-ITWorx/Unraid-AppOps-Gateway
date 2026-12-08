import type { PolicyDecision, RiskLevel } from "@/types/appops";

export type PolicyActionKind = "blocked" | "critical_override_required" | "approval" | "execute";

export interface PolicyActionState {
  kind: PolicyActionKind;
  interactive: boolean;
  fallbackMessage: string | null;
}

export const getPolicyActionState = (
  decision: PolicyDecision | string,
  risk: RiskLevel,
  hasExecuteHandler: boolean,
  hasApprovalHandler: boolean,
  explicitOverride = false,
): PolicyActionState => {
  const normalizedDecision = decision.toLowerCase();

  if (risk === "critical" && !explicitOverride) {
    return {
      kind: "critical_override_required",
      interactive: true,
      fallbackMessage: "Kritieke actie vereist handmatige override in Safety Center.",
    };
  }

  if (normalizedDecision === "blocked") {
    return {
      kind: "blocked",
      interactive: false,
      fallbackMessage: null,
    };
  }

  if (normalizedDecision === "approval_required") {
    return {
      kind: "approval",
      interactive: hasApprovalHandler,
      fallbackMessage: hasApprovalHandler ? null : "Goedkeuringsflow is voor deze actie nog niet aangesloten.",
    };
  }

  return {
    kind: "execute",
    interactive: hasExecuteHandler,
    fallbackMessage: hasExecuteHandler ? null : "Deze actie heeft nog geen veilige uitvoerflow in AppOps V1.",
  };
};

export const getPolicyActionButtonLabel = (
  decision: PolicyDecision | string,
  label: string,
): string => {
  if (decision.toLowerCase() === "approval_required") {
    return `Vraag goedkeuring: ${label}`;
  }
  return label;
};
