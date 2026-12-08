import type { PolicyDecision, PolicyRule, RiskLevel, SourceType } from "../types/appops.ts";

export interface PolicyFilterOptions {
  query: string;
  risk: "all" | RiskLevel;
  source: "all" | Extract<SourceType, "voice" | "manual">;
  decision: "all" | PolicyDecision;
}

export interface PolicyEmptyStateAction {
  label: string;
  href: string;
}

export interface PolicyEmptyState {
  title: string;
  message: string;
  actions: PolicyEmptyStateAction[];
}

export const filterPolicyRules = (
  policies: PolicyRule[],
  options: PolicyFilterOptions,
): PolicyRule[] => {
  const query = options.query.trim().toLowerCase();

  return policies.filter(policy => {
    if (options.risk !== "all" && policy.risk !== options.risk) return false;

    if (options.decision !== "all") {
      if (options.source === "voice" && policy.voice !== options.decision) return false;
      if (options.source === "manual" && policy.manual !== options.decision) return false;
      if (options.source === "all" && policy.voice !== options.decision && policy.manual !== options.decision) return false;
    }

    if (!query) return true;

    return [
      policy.id,
      policy.action,
      policy.target,
      policy.risk,
      policy.voice,
      policy.manual,
      policy.reason || "",
    ].some(value => String(value).toLowerCase().includes(query));
  });
};

export const buildPolicyEmptyState = (
  options: { totalPolicies: number; visiblePolicies: number; query: string; risk: string; source: string; decision: string },
): PolicyEmptyState => {
  const query = options.query.trim();

  if (options.totalPolicies === 0) {
    return {
      title: "Geen policies geladen",
      message: "De policy matrix is leeg of kon nog niet worden gevuld. AppOps voert geen acties uit zonder expliciete policy-evaluatie.",
      actions: [
        { label: "Command Center", href: "/command-center" },
        { label: "Open Safety Center", href: "/safety" },
      ],
    };
  }

  if (query || options.risk !== "all" || options.source !== "all" || options.decision !== "all") {
    return {
      title: "Geen policies voor deze filter",
      message: query
        ? `Er is geen policyregel gevonden voor "${query}". Gebruik Command Center, Audit of Safety om dezelfde operatorcontext verder te volgen.`
        : "Er zijn policies beschikbaar, maar niet voor deze risk/source/decision-combinatie.",
      actions: [
        { label: "Toon alle policies", href: "/policies" },
        { label: "Simuleer in Command Center", href: query ? `/command-center?query=${encodeURIComponent(query)}` : "/command-center" },
        ...(query ? [{ label: "Zoek in Audit", href: `/audit?query=${encodeURIComponent(query)}` }] : []),
        { label: "Open Safety Center", href: "/safety" },
      ],
    };
  }

  return {
    title: "Geen zichtbare policies",
    message: "De huidige selectie bevat geen policyregels. Toon alles of gebruik Command Center voor een policy-aware intent preview.",
    actions: [
      { label: "Toon alle policies", href: "/policies" },
      { label: "Command Center", href: "/command-center" },
    ],
  };
};
