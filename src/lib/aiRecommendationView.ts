import type { AIRecommendation } from "@/types/ai";

type RecommendationStatus = AIRecommendation["status"];

export type AiRecommendationActions = {
  primary: { label: string; status: RecommendationStatus };
  secondary: { label: string; status: RecommendationStatus };
  destructive: { label: string; status: RecommendationStatus };
  executionCopyAllowed: boolean;
};

export const getAiRecommendationActions = (): AiRecommendationActions => ({
  primary: { label: "Markeer reviewed", status: "applied" },
  secondary: { label: "Snooze", status: "snoozed" },
  destructive: { label: "Dismiss", status: "dismissed" },
  executionCopyAllowed: false,
});
