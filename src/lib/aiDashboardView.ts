import type { AISummary } from "@/types/ai";

export type AiDashboardView = {
  securityLabel: string;
  securityTone: "emerald" | "amber" | "rose";
  riskCopy: string;
  storageCopy: string;
  activityItems: Array<{
    title: string;
    description: string;
    tone: "blue" | "amber" | "emerald";
  }>;
};

export const buildAiDashboardView = (summary: AISummary): AiDashboardView => {
  const securityTone = summary.securityScore >= 80 ? "emerald" : summary.securityScore >= 60 ? "amber" : "rose";
  const securityLabel = summary.securityScore >= 80 ? "Stabiel" : summary.securityScore >= 60 ? "Aandacht" : "Review nodig";

  return {
    securityLabel,
    securityTone,
    riskCopy: "Gebaseerd op live Security Reviewer en Safety signalen.",
    storageCopy: summary.storageForecast.toLowerCase().includes("coverage partial")
      ? "Coverage is gedeeltelijk; forecast blijft indicatief."
      : "Gebaseerd op beschikbare live status en connectorcoverage.",
    activityItems: [
      {
        title: "Security Reviewer data gekoppeld",
        description: `${summary.currentRisks} risico(s) en ${summary.recommendedActions} aanbeveling(en) uit live advisory endpoints.`,
        tone: "blue",
      },
      {
        title: "Recommendations zijn review-only",
        description: "Lifecycle knoppen markeren alleen reviewed, snoozed of dismissed in de UI.",
        tone: "amber",
      },
    ],
  };
};
