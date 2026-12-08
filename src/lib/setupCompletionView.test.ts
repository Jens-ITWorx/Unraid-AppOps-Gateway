import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { SetupStatus } from "@/types/appops";
import { shouldShowManualSetupComplete } from "./setupCompletionView.ts";

const setupStatus = (overrides: Partial<SetupStatus>): SetupStatus => ({
  firstRunCompleted: false,
  setupComplete: false,
  liveReady: false,
  coverageComplete: false,
  securityCoveragePartial: false,
  requiredStepsComplete: false,
  optionalStepsComplete: false,
  reviewBlockers: 0,
  managedApps: 0,
  needsReview: 0,
  missingOptionalSources: [],
  steps: [],
  warnings: [],
  nextActions: [],
  blockers: [],
  summary: {
    containersDiscovered: 0,
    appsManaged: 0,
    appsNeedReview: 0,
    connectorsMissingConfig: 0,
  },
  ...overrides,
});

describe("shouldShowManualSetupComplete", () => {
  it("hides manual completion when required setup is incomplete", () => {
    assert.equal(shouldShowManualSetupComplete(setupStatus({
      requiredStepsComplete: false,
      blockers: ["portainer_required"],
    })), false);
  });

  it("hides manual completion when setup is already live-ready", () => {
    assert.equal(shouldShowManualSetupComplete(setupStatus({
      requiredStepsComplete: true,
      setupComplete: true,
      liveReady: true,
    })), false);
  });

  it("shows manual completion only as a recovery fallback after required steps are complete", () => {
    assert.equal(shouldShowManualSetupComplete(setupStatus({
      requiredStepsComplete: true,
      blockers: [],
      setupComplete: false,
      liveReady: false,
    })), true);
  });
});
