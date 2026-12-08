import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { App } from "@/types/appops";
import { buildAppReviewClosure } from "./appReviewClosure.ts";

const app = (overrides: Partial<App>): App => ({
  id: "sonarr",
  name: "Sonarr",
  category: "Media",
  status: "healthy",
  criticality: "low",
  connectorStatus: "connected",
  containerStatus: "running",
  voiceEnabled: false,
  discoveryStatus: "managed",
  needsReview: false,
  ...overrides,
});

describe("buildAppReviewClosure", () => {
  it("marks managed connected apps as review complete", () => {
    const closure = buildAppReviewClosure(app({}));

    assert.equal(closure.state, "complete");
    assert.equal(closure.title, "Review afgerond");
    assert.equal(closure.actions.length, 0);
  });

  it("routes actionable discovery states back to setup review", () => {
    const closure = buildAppReviewClosure(app({
      id: "unmapped-container",
      name: "Unmapped Container",
      discoveryStatus: "unmapped",
      needsReview: true,
      discovery_confidence: 0.42,
    }));

    assert.equal(closure.state, "needs_review");
    assert.equal(closure.status, "warning");
    assert.equal(closure.actions[0].href, "/setup?step=review");
    assert.match(closure.description, /review/i);
    assert.ok(closure.badges.includes("confidence 42%"));
  });

  it("routes missing connector config to the connector setup deep-link", () => {
    const closure = buildAppReviewClosure(app({
      id: "radarr",
      name: "Radarr",
      connectorStatus: "missing_config",
      connector_type: "radarr",
      connector_required_secrets: ["RADARR_API_KEY"],
    }));

    assert.equal(closure.state, "connector_missing");
    assert.equal(closure.status, "missing_config");
    assert.equal(closure.actions[0].href, "/setup?step=connectors&connector=radarr");
    assert.ok(closure.badges.includes("radarr"));
    assert.ok(closure.badges.includes("1 secret"));
  });

  it("keeps protected apps in an explicit operator-review tone", () => {
    const closure = buildAppReviewClosure(app({
      id: "authentik",
      name: "Authentik",
      protected: true,
      lifecycle_state: "changed",
      connector_status: "connected",
      criticality: "critical",
    }));

    assert.equal(closure.state, "protected_review");
    assert.equal(closure.status, "warning");
    assert.ok(closure.badges.includes("protected"));
    assert.match(closure.description, /operator review/i);
  });
});
