import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { Container, DiscoveredContainer } from "@/types/appops";
import { mergeInventoryContainersWithLive } from "./containerInventoryMerge.ts";

const liveContainer = (overrides: Partial<Container>): Container => ({
  id: "live-1",
  name: "radarr",
  appId: "radarr",
  state: "running",
  health: "healthy",
  image: "radarr:latest",
  ports: ["7878:7878"],
  cpu: "n/a",
  ram: "n/a",
  restartCount: 0,
  criticality: "medium",
  voiceEnabled: false,
  protected: false,
  ...overrides,
});

const discoveredContainer = (overrides: Partial<DiscoveredContainer>): DiscoveredContainer => ({
  id: "dc-1",
  discoveryRunId: "run-1",
  containerId: "live-1",
  name: "radarr",
  image: "radarr:latest",
  state: "running",
  status: "running",
  ports: [7878],
  mounts: [],
  networks: [],
  labels: {},
  suggestedAppId: "radarr",
  displayName: "Radarr",
  suggestedAppType: "media",
  suggestedCategory: "media",
  suggestedCriticality: "medium",
  suggestedConnector: "radarr",
  suggestedPolicyProfile: "media",
  protected: true,
  confidence: 0.9,
  reasons: [],
  importStatus: "managed",
  source: "portainer",
  lifecycleState: "managed",
  connectorRequiredSecrets: [],
  actionsAvailable: [],
  setupChecklist: [],
  ...overrides,
});

describe("mergeInventoryContainersWithLive", () => {
  it("keeps live portainer URLs while adding inventory metadata", () => {
    const merged = mergeInventoryContainersWithLive(
      [liveContainer({ portainerUrl: "http://portainer/container/live-1" })],
      [discoveredContainer({ matchedAppId: "radarr", isManaged: true })],
    );

    assert.equal(merged.length, 1);
    assert.equal(merged[0].id, "live-1");
    assert.equal(merged[0].portainerUrl, "http://portainer/container/live-1");
    assert.equal(merged[0].protected, true);
    assert.equal(merged[0].isManaged, true);
    assert.equal(merged[0].connectorType, "radarr");
  });

  it("preserves live resource metrics when inventory metadata is merged later", () => {
    const merged = mergeInventoryContainersWithLive(
      [liveContainer({
        cpu: "12.3%",
        ram: "256 MiB / 1 GiB",
        metricsStatus: "measured",
        metricsSource: "portainer.docker.stats",
      })],
      [discoveredContainer({ matchedAppId: "radarr", isManaged: true })],
    );

    assert.equal(merged[0].cpu, "12.3%");
    assert.equal(merged[0].ram, "256 MiB / 1 GiB");
    assert.equal(merged[0].metricsStatus, "measured");
    assert.equal(merged[0].metricsSource, "portainer.docker.stats");
  });

  it("does not append inventory-only containers when live containers are available", () => {
    const merged = mergeInventoryContainersWithLive(
      [liveContainer({ id: "live-1", name: "radarr" })],
      [
        discoveredContainer({ containerId: "live-1", name: "radarr", matchedAppId: "radarr" }),
        discoveredContainer({ containerId: "historical-1", name: "old-pre-container", suggestedAppId: "old-pre-container" }),
      ],
    );

    assert.equal(merged.length, 1);
    assert.equal(merged[0].id, "live-1");
    assert.equal(merged[0].name, "radarr");
  });

  it("falls back to live containers when inventory is empty", () => {
    const live = [liveContainer({ id: "live-only", name: "plex" })];

    assert.deepEqual(mergeInventoryContainersWithLive(live, []), live);
  });
});
