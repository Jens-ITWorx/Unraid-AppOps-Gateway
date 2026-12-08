import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { DiscoveredContainer } from "@/types/appops";
import {
  buildInventoryEmptyState,
  buildInventoryReviewQueue,
  setInventoryVisibleSelection,
  type InventoryReviewFilter,
} from "./inventoryReviewQueue.ts";

const discovered = (overrides: Partial<DiscoveredContainer>): DiscoveredContainer => ({
  id: "dc-sonarr",
  discoveryRunId: "disc-1",
  containerId: "sonarr-container",
  name: "binhex-sonarr",
  image: "binhex/arch-sonarr",
  state: "running",
  status: "running",
  ports: ["8989:8989"],
  mounts: [],
  networks: [],
  labels: {},
  suggestedAppId: "sonarr",
  displayName: "Sonarr",
  suggestedAppType: "media",
  suggestedCategory: "media",
  suggestedCriticality: "medium",
  suggestedConnector: "sonarr",
  suggestedPolicyProfile: "media_manager",
  protected: false,
  confidence: 0.9,
  reasons: ["Known Sonarr pattern."],
  importStatus: "discovered",
  ...overrides,
});

describe("buildInventoryReviewQueue", () => {
  it("summarizes actionable, unknown, protected and connector-ready work", () => {
    const queue = buildInventoryReviewQueue([
      discovered({ id: "dc-sonarr", suggestedConnector: "sonarr", importStatus: "discovered" }),
      discovered({ id: "dc-unknown", name: "mystery", suggestedAppType: "unknown", suggestedConnector: "none", confidence: 0.2, importStatus: "unmapped" }),
      discovered({ id: "dc-auth", name: "authentik", protected: true, suggestedCriticality: "critical", suggestedConnector: "authentik", importStatus: "changed" }),
      discovered({ id: "dc-managed", name: "managed", importStatus: "managed" }),
      discovered({ id: "dc-missing", name: "retired", importStatus: "missing" }),
    ], { filter: "all", query: "" });

    assert.deepEqual(queue.summary, {
      total: 5,
      actionable: 3,
      unknown: 1,
      protected: 1,
      connectorReady: 2,
      changed: 1,
      selectedActionable: 0,
    });
    assert.deepEqual(queue.lanes.map((lane) => [lane.id, lane.count]), [
      ["review_now", 3],
      ["connector_ready", 2],
      ["unknown_generic", 1],
      ["closed", 2],
    ]);
  });

  it("sorts protected, changed, connector-ready and unknown work before low-risk items", () => {
    const queue = buildInventoryReviewQueue([
      discovered({ id: "dc-low", name: "low", suggestedConnector: "none", suggestedAppType: "unknown", confidence: 0.2, importStatus: "unmapped" }),
      discovered({ id: "dc-connector", name: "radarr", suggestedConnector: "radarr", suggestedCriticality: "medium", importStatus: "discovered" }),
      discovered({ id: "dc-protected", name: "authentik", protected: true, suggestedCriticality: "critical", importStatus: "changed" }),
    ], { filter: "all", query: "" });

    assert.deepEqual(queue.items.map((item) => item.id), ["dc-protected", "dc-connector", "dc-low"]);
    assert.deepEqual(queue.items.map((item) => item.recommendedAction), ["review_protected", "import_connector", "review_generic"]);
  });

  it("filters by queue facets and search text", () => {
    const cases: Array<[InventoryReviewFilter, string[]]> = [
      ["actionable", ["dc-auth", "dc-sonarr", "dc-unknown"]],
      ["connector_ready", ["dc-auth", "dc-sonarr"]],
      ["unknown", ["dc-unknown"]],
      ["protected", ["dc-auth"]],
      ["changed", ["dc-auth"]],
      ["closed", ["dc-managed", "dc-missing"]],
    ];
    const containers = [
      discovered({ id: "dc-sonarr", name: "binhex-sonarr", suggestedConnector: "sonarr" }),
      discovered({ id: "dc-unknown", name: "mystery", displayName: "Mystery", image: "local/mystery", suggestedAppId: "mystery", suggestedAppType: "unknown", suggestedConnector: "none", confidence: 0.2, importStatus: "unmapped", reasons: ["No known pattern."] }),
      discovered({ id: "dc-auth", name: "authentik", displayName: "Authentik", image: "ghcr.io/goauthentik/server", suggestedAppId: "authentik", suggestedConnector: "authentik", protected: true, suggestedCriticality: "critical", importStatus: "changed", reasons: ["Known auth app."] }),
      discovered({ id: "dc-managed", name: "managed", displayName: "Managed", image: "local/managed", suggestedAppId: "managed", suggestedConnector: "none", importStatus: "managed", reasons: ["Managed app."] }),
      discovered({ id: "dc-missing", name: "retired", displayName: "Retired", image: "local/retired", suggestedAppId: "retired", suggestedConnector: "none", importStatus: "missing", reasons: ["No longer present."] }),
    ];

    for (const [filter, expected] of cases) {
      assert.deepEqual(buildInventoryReviewQueue(containers, { filter, query: "" }).items.map((item) => item.id), expected);
    }

    assert.deepEqual(buildInventoryReviewQueue(containers, { filter: "all", query: "sonarr" }).items.map((item) => item.id), ["dc-sonarr"]);
  });

  it("selects and clears only visible actionable items", () => {
    const queue = buildInventoryReviewQueue([
      discovered({ id: "dc-actionable", importStatus: "discovered" }),
      discovered({ id: "dc-managed", importStatus: "managed" }),
    ], { filter: "all", query: "" }, { "outside-filter": true });

    assert.equal(queue.summary.selectedActionable, 0);
    assert.deepEqual(setInventoryVisibleSelection(queue.items, { "outside-filter": true }, true), {
      "outside-filter": true,
      "dc-actionable": true,
    });
    assert.deepEqual(setInventoryVisibleSelection(queue.items, { "outside-filter": true, "dc-actionable": true }, false), {
      "outside-filter": true,
    });
  });

  it("builds safe empty-state handoff links for focused inventory queries", () => {
    const state = buildInventoryEmptyState({
      totalContainers: 4,
      visibleContainers: 0,
      query: "plex",
      filter: "connector_ready",
    });

    assert.equal(state.title, "Geen inventory-items voor deze filter");
    assert.deepEqual(state.actions, [
      { label: "Toon volledige inventory", href: "/inventory" },
      { label: "Open Apps", href: "/apps?query=plex" },
      { label: "Zoek in Audit", href: "/audit?query=plex" },
      { label: "Open Operations Map", href: "/operations-map?query=plex" },
    ]);
  });

  it("keeps an empty discovery inventory explicit", () => {
    const state = buildInventoryEmptyState({
      totalContainers: 0,
      visibleContainers: 0,
      query: "",
      filter: "all",
    });

    assert.equal(state.title, "Geen discovery-items beschikbaar");
    assert.deepEqual(state.actions, [
      { label: "Run Discovery", href: "/inventory" },
      { label: "Open Setup", href: "/setup" },
    ]);
  });
});
