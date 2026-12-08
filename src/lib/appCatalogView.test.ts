import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { App, DiscoveredContainer } from "../types/appops.ts";
import { buildAppCategoryFilters, buildAppInventoryReviewSignal, DEFAULT_APP_CATALOG_FILTER, filterCanonicalAppsForCatalog, isInventoryOnlyApp } from "./appCatalogView.ts";

const app = (overrides: Partial<App> = {}): App => ({
  id: "sonarr",
  name: "Sonarr",
  category: "Media",
  status: "healthy",
  criticality: "medium",
  connectorStatus: "connected",
  containerStatus: "running",
  voiceEnabled: false,
  protected: false,
  ...overrides,
});

const discovered = (overrides: Partial<DiscoveredContainer> = {}): DiscoveredContainer => ({
  id: "dc-1",
  discoveryRunId: "run-1",
  containerId: "container-1",
  name: "unknown-service",
  image: "unknown:latest",
  state: "running",
  status: "running",
  ports: [],
  mounts: [],
  networks: [],
  labels: {},
  suggestedAppId: "unknown-service",
  displayName: "Unknown service",
  suggestedAppType: "unknown",
  suggestedCategory: "Generic",
  suggestedCriticality: "medium",
  suggestedConnector: "none",
  suggestedPolicyProfile: "generic_unknown",
  protected: false,
  confidence: 0.4,
  reasons: [],
  importStatus: "unmapped",
  source: "portainer",
  lifecycleState: "unmapped",
  connectorRequiredSecrets: [],
  actionsAvailable: [],
  setupChecklist: [],
  ...overrides,
});

describe("appCatalogView", () => {
  it("opens the live catalog on all canonical apps", () => {
    assert.equal(DEFAULT_APP_CATALOG_FILTER, "all");
  });

  it("keeps inventory-only discovered apps out of the live app catalog", () => {
    const apps = [
      app({ id: "sonarr" }),
      app({ id: "discovered-old-container", name: "Old container", discoveryStatus: "unmapped", needsReview: true }),
      app({ id: "radarr" }),
    ];

    assert.equal(isInventoryOnlyApp(apps[1]), true);
    assert.deepEqual(filterCanonicalAppsForCatalog(apps).map(item => item.id), ["sonarr", "radarr"]);
  });

  it("summarizes discovery review workload without turning it into live apps", () => {
    const signal = buildAppInventoryReviewSignal([
      discovered({ id: "unknown", importStatus: "unmapped", suggestedAppType: "unknown" }),
      discovered({ id: "changed", importStatus: "changed", suggestedAppType: "media", protected: true }),
      discovered({ id: "managed", importStatus: "managed", suggestedAppType: "media" }),
      discovered({ id: "ignored", importStatus: "ignored", suggestedAppType: "unknown" }),
    ]);

    assert.equal(signal.total, 4);
    assert.equal(signal.actionable, 2);
    assert.equal(signal.unknown, 1);
    assert.equal(signal.changed, 1);
    assert.equal(signal.protected, 1);
  });

  it("builds category filters from the live catalog and keeps useful custom categories", () => {
    const categories = buildAppCategoryFilters([
      app({ category: "Media" }),
      app({ id: "brain", category: "Productivity" }),
      app({ id: "quiz", category: "AI" }),
      app({ id: "custom", category: "Custom Operations" }),
      app({ id: "unknown", category: "Unknown" }),
    ]);

    assert.deepEqual(categories, ["Media", "AI", "Productivity", "Custom Operations"]);
  });
});
