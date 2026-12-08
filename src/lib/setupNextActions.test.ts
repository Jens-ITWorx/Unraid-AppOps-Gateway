import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { SetupStatus } from "@/types/appops";
import { buildSetupNextActions } from "./setupNextActions.ts";

const setupStatus = (overrides: Partial<SetupStatus>): SetupStatus => ({
  firstRunCompleted: true,
  setupComplete: true,
  liveReady: true,
  coverageComplete: false,
  securityCoveragePartial: true,
  requiredStepsComplete: true,
  optionalStepsComplete: false,
  reviewBlockers: 0,
  managedApps: 79,
  needsReview: 0,
  missingOptionalSources: [],
  steps: [],
  warnings: [],
  nextActions: [],
  blockers: [],
  summary: {
    containersDiscovered: 127,
    appsManaged: 79,
    appsNeedReview: 0,
    connectorsMissingConfig: 0,
  },
  ...overrides,
});

describe("buildSetupNextActions", () => {
  it("turns optional connector next actions into connector setup CTAs", () => {
    const actions = buildSetupNextActions(setupStatus({
      missingOptionalSources: ["nginx_proxy_manager", "plex"],
      nextActions: [
        { id: "configure_optional_nginx_proxy_manager", required: false },
        { id: "configure_optional_plex", required: false },
      ],
    }));

    assert.deepEqual(actions.map((action) => ({
      id: action.id,
      label: action.label,
      targetStep: action.targetStep,
      connectorId: action.connectorId,
      required: action.required,
    })), [
      {
        id: "configure_optional_nginx_proxy_manager",
        label: "Configureer Nginx Proxy Manager",
        targetStep: "connectors",
        connectorId: "nginx_proxy_manager",
        required: false,
      },
      {
        id: "configure_optional_plex",
        label: "Configureer Plex",
        targetStep: "connectors",
        connectorId: "plex",
        required: false,
      },
    ]);
  });

  it("falls back to missing optional sources when backend nextActions are absent", () => {
    const actions = buildSetupNextActions(setupStatus({
      missingOptionalSources: ["radarr"],
      nextActions: [],
    }));

    assert.equal(actions.length, 1);
    assert.equal(actions[0].id, "configure_optional_radarr");
    assert.equal(actions[0].description, "Optionele Radarr coverage aanvullen. Dit blokkeert live-ready niet.");
  });

  it("keeps required setup actions separate from optional coverage", () => {
    const actions = buildSetupNextActions(setupStatus({
      liveReady: false,
      setupComplete: false,
      blockers: ["portainer_not_connected"],
      nextActions: [{ id: "reconcile_setup_state", required: true }],
    }));

    assert.deepEqual(actions.map((action) => ({
      id: action.id,
      label: action.label,
      targetStep: action.targetStep,
      tone: action.tone,
    })), [
      {
        id: "reconcile_setup_state",
        label: "Reconcile setup state",
        targetStep: "complete",
        tone: "required",
      },
    ]);
  });
});
