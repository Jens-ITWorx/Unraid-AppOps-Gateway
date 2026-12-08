import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { Container } from "../types/appops.ts";
import { buildContainerFocusSummary, filterContainersByFocus } from "./containerFocusView.ts";

const container = (overrides: Partial<Container> = {}): Container => ({
  id: "container-1",
  name: "widefrog",
  appId: "widefrog",
  state: "running",
  health: "healthy",
  image: "widefrog:latest",
  ports: [],
  cpu: "2%",
  ram: "512 MiB",
  restartCount: 0,
  criticality: "medium",
  voiceEnabled: false,
  protected: false,
  connectorType: "widefrog",
  importStatus: "managed",
  ...overrides,
});

describe("containerFocusView", () => {
  it("separates operational attention from missing telemetry coverage", () => {
    const containers = [
      container(),
      container({ id: "unhealthy", name: "broken", health: "unhealthy" }),
      container({ id: "unknown", name: "unknown", importStatus: "unmapped", connectorType: "none" }),
      container({ id: "no-metrics", name: "no-metrics", cpu: "n/a", ram: "n/a" }),
      container({ id: "stopped-no-metrics", name: "stopped", state: "exited", cpu: "n/a", ram: "n/a", metricsStatus: "not_running" }),
    ];

    const summary = buildContainerFocusSummary(containers);

    assert.equal(summary.total, 5);
    assert.equal(summary.attention, 2);
    assert.equal(summary.unhealthy, 1);
    assert.equal(summary.unmapped, 1);
    assert.equal(summary.missingMetrics, 1);
    assert.equal(summary.measuredMetrics, 3);
  });

  it("keeps the default focus on unhealthy or unmapped containers", () => {
    const containers = [
      container({ id: "ok" }),
      container({ id: "broken", health: "unhealthy" }),
      container({ id: "unknown", importStatus: "unmapped" }),
      container({ id: "metrics-only", cpu: "n/a", ram: "n/a" }),
    ];

    assert.deepEqual(filterContainersByFocus(containers, "attention").map(item => item.id), ["broken", "unknown"]);
    assert.deepEqual(filterContainersByFocus(containers, "missing_metrics").map(item => item.id), ["metrics-only"]);
  });
});
