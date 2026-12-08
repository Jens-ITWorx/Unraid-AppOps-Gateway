import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { SetupStatus } from "@/types/appops";
import { getSetupBannerKind } from "./setupBannerView.ts";

const setupStatus = (overrides: Partial<SetupStatus>): SetupStatus => ({
  firstRunCompleted: true,
  setupComplete: true,
  liveReady: true,
  coverageComplete: true,
  securityCoveragePartial: false,
  requiredStepsComplete: true,
  optionalStepsComplete: true,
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

describe("getSetupBannerKind", () => {
  it("keeps the shell quiet while setup status is unknown or transiently unavailable", () => {
    assert.equal(getSetupBannerKind(null), "hidden");
  });

  it("shows setup incomplete only when required readiness is explicitly open", () => {
    assert.equal(getSetupBannerKind(setupStatus({
      liveReady: false,
      requiredStepsComplete: false,
      blockers: ["portainer_required"],
    })), "setup_incomplete");
  });

  it("shows partial coverage only after required setup is live ready", () => {
    assert.equal(getSetupBannerKind(setupStatus({
      liveReady: true,
      requiredStepsComplete: true,
      coverageComplete: false,
      missingOptionalSources: ["plex"],
    })), "coverage_partial");
  });

  it("hides all setup banners when live setup and optional coverage are complete", () => {
    assert.equal(getSetupBannerKind(setupStatus({})), "hidden");
  });
});
