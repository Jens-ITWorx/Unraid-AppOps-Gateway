import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { DiscoveredContainer } from "@/types/appops";
import { buildReviewSelection, buildReviewWorkload, setVisibleActionableSelection } from "./reviewWorkload.ts";

const container = (overrides: Partial<DiscoveredContainer>): DiscoveredContainer => ({
  id: "dc-1",
  discoveryRunId: "run-1",
  containerId: "container-1",
  name: "container-one",
  image: "example/image:latest",
  state: "running",
  status: "Up",
  ports: [],
  mounts: [],
  networks: [],
  labels: {},
  suggestedAppId: "app-one",
  displayName: "Container One",
  suggestedAppType: "generic",
  suggestedCategory: "Generic",
  suggestedCriticality: "low",
  suggestedConnector: "none",
  suggestedPolicyProfile: "default",
  protected: false,
  confidence: 0.8,
  reasons: [],
  importStatus: "managed",
  ...overrides,
});

describe("buildReviewWorkload", () => {
  it("puts actionable protected and high-risk containers first", () => {
    const view = buildReviewWorkload([
      container({ id: "managed", displayName: "Already Managed", importStatus: "managed", suggestedCriticality: "critical", protected: true, suggestedConnector: "nginx_proxy_manager", suggestedAppType: "nginx_proxy_manager" }),
      container({ id: "low", displayName: "Low Item", importStatus: "discovered", suggestedCriticality: "low", suggestedConnector: "sonarr", suggestedAppType: "sonarr" }),
      container({ id: "critical", displayName: "Critical Proxy", importStatus: "changed", suggestedCriticality: "critical", protected: true, suggestedConnector: "nginx_proxy_manager", suggestedAppType: "nginx_proxy_manager" }),
      container({ id: "unknown", displayName: "Unknown Item", importStatus: "unmapped", suggestedAppType: "unknown", confidence: 0.2 }),
    ], { filter: "all", query: "" });

    assert.deepEqual(view.items.map((item) => item.id), ["critical", "unknown", "low", "managed"]);
    assert.equal(view.summary.actionable, 3);
    assert.equal(view.summary.protected, 2);
    assert.equal(view.summary.highRisk, 2);
    assert.equal(view.summary.unknown, 1);
  });

  it("filters to actionable items and keeps managed or ignored items out", () => {
    const view = buildReviewWorkload([
      container({ id: "managed", importStatus: "managed" }),
      container({ id: "ignored", importStatus: "ignored" }),
      container({ id: "changed", importStatus: "changed" }),
    ], { filter: "actionable", query: "" });

    assert.deepEqual(view.items.map((item) => item.id), ["changed"]);
  });

  it("searches by display name, container name, type, category and connector", () => {
    const view = buildReviewWorkload([
      container({ id: "radarr", displayName: "Radarr", name: "radarr", suggestedConnector: "radarr" }),
      container({ id: "proxy", displayName: "NginxProxyManager", name: "npm", suggestedCategory: "Network", suggestedConnector: "nginx_proxy_manager" }),
    ], { filter: "all", query: "network" });

    assert.deepEqual(view.items.map((item) => item.id), ["proxy"]);
  });

  it("summarizes visible actionable selection without counting managed rows", () => {
    const view = buildReviewWorkload([
      container({ id: "managed", importStatus: "managed" }),
      container({ id: "changed", importStatus: "changed" }),
      container({ id: "ignored", importStatus: "ignored" }),
      container({ id: "missing", importStatus: "missing" }),
    ], { filter: "all", query: "" });

    const selection = buildReviewSelection(view.items, {
      changed: true,
      managed: true,
      hidden: true,
    });

    assert.deepEqual(selection.visibleActionableIds.sort(), ["changed", "missing"]);
    assert.equal(selection.selectedVisibleActionable, 1);
    assert.equal(selection.selectedTotal, 3);
    assert.equal(selection.allVisibleActionableSelected, false);
  });

  it("selects or clears only visible actionable rows", () => {
    const items = [
      container({ id: "changed", importStatus: "changed" }),
      container({ id: "managed", importStatus: "managed" }),
      container({ id: "missing", importStatus: "missing" }),
    ];

    const selected = setVisibleActionableSelection(items, { hidden: true, managed: true }, true);
    assert.deepEqual(selected, {
      hidden: true,
      managed: true,
      changed: true,
      missing: true,
    });

    const cleared = setVisibleActionableSelection(items, selected, false);
    assert.deepEqual(cleared, {
      hidden: true,
      managed: true,
    });
  });
});
