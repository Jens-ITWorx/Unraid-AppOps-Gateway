import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildRemediationPlannerLoadState } from "./remediationPlannerLoadState.ts";
import type { RemediationPlanCollection } from "../types/appops.ts";

const planPayload: RemediationPlanCollection = {
  status: "ok",
  generatedAt: "2026-07-08T00:00:00Z",
  total: 1,
  plans: [
    {
      id: "plan-1",
      title: "Review exposure",
      description: "Review public exposure.",
      sourceType: "security_finding",
      sourceId: "finding-1",
      severity: "medium",
      confidence: "high",
      status: "draft",
      affectedResources: ["nginx"],
      prerequisites: [],
      steps: [],
      verificationChecks: [],
      blockedActions: [],
      approvalRequirements: [],
      riskAssessment: "Review required.",
      estimatedImpact: "None.",
      rollbackNotes: "No automatic change.",
      auditPreview: "preview",
      createdAt: "2026-07-08T00:00:00Z",
      updatedAt: "2026-07-08T00:00:00Z",
      executable: false,
    },
  ],
};

describe("remediationPlannerLoadState", () => {
  it("keeps usable plan data when secondary reads fail", () => {
    const state = buildRemediationPlannerLoadState({
      currentSelectedId: null,
      planResult: { status: "fulfilled", value: planPayload },
      findingResult: { status: "rejected", reason: new Error("findings failed") },
      recommendationResult: { status: "rejected", reason: new Error("recommendations failed") },
    });

    assert.equal(state.plans.length, 1);
    assert.equal(state.selectedId, "plan-1");
    assert.deepEqual(state.findings, []);
    assert.deepEqual(state.recommendations, []);
    assert.match(state.errorMessage || "", /deels geladen/i);
  });

  it("turns loading into an empty safe state when all reads fail", () => {
    const state = buildRemediationPlannerLoadState({
      currentSelectedId: "old",
      planResult: { status: "rejected", reason: new Error("plans failed") },
      findingResult: { status: "rejected", reason: new Error("findings failed") },
      recommendationResult: { status: "rejected", reason: new Error("recommendations failed") },
    });

    assert.deepEqual(state.plans, []);
    assert.equal(state.selectedId, null);
    assert.match(state.errorMessage || "", /laden mislukt/i);
  });
});
