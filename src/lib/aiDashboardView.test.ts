import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { AISummary } from "@/types/ai";
import { buildAiDashboardView } from "./aiDashboardView.ts";

const summary = (overrides: Partial<AISummary>): AISummary => ({
  dailySummary: "AI advisor draait read-only.",
  currentRisks: 0,
  recommendedActions: 0,
  storageForecast: "Geen forecast.",
  securityScore: 100,
  autopilotStatus: "off",
  ...overrides,
});

describe("buildAiDashboardView", () => {
  it("labels low security scores as review required instead of stable", () => {
    const view = buildAiDashboardView(summary({ securityScore: 52, currentRisks: 7 }));

    assert.equal(view.securityLabel, "Review nodig");
    assert.equal(view.securityTone, "rose");
    assert.equal(view.riskCopy, "Gebaseerd op live Security Reviewer en Safety signalen.");
  });

  it("keeps activity copy advisory and avoids fake execution claims", () => {
    const view = buildAiDashboardView(summary({ recommendedActions: 7 }));

    assert.deepEqual(view.activityItems.map((item) => item.title), [
      "Security Reviewer data gekoppeld",
      "Recommendations zijn review-only",
    ]);
    assert.ok(view.activityItems.every((item) => !item.description.toLowerCase().includes("uitgevoerd")));
    assert.ok(view.activityItems.every((item) => !item.description.toLowerCase().includes("succes")));
  });
});
