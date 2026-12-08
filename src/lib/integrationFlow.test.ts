import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { IntegrationStatus } from "../types/appops.ts";
import { getIntegrationRuntimeStates } from "./integrationFlow.ts";

const verifiedStatus: IntegrationStatus = {
  mcp: {
    enabled: true,
    authenticated: true,
    transport: "streamable_http",
    endpoint: "/mcp",
    scope: "read_only",
    state: "listening",
    toolCount: 8,
  },
  rag: {
    status: "ready",
    engine: "local-hybrid",
    chunks: 42,
    sources: 8,
    secretsIndexed: false,
    secretScanStatus: "passed",
    generationMode: "extractive",
  },
  n8n: {
    enabled: true,
    authenticated: true,
    endpoint: "/api/integrations/n8n",
    canExecute: false,
    capabilities: ["event_feed", "preflight", "create_approval"],
    state: "reachable",
  },
};

describe("governed integration flow", () => {
  it("only reports verified runtime states as healthy", () => {
    assert.deepEqual(getIntegrationRuntimeStates(verifiedStatus, false, false), {
      mcp: "healthy",
      rag: "healthy",
      n8n: "healthy",
      executionBoundary: "healthy",
    });
  });

  it("never paints stale data green while the status request is unavailable", () => {
    assert.deepEqual(getIntegrationRuntimeStates(verifiedStatus, false, true), {
      mcp: "unknown",
      rag: "unknown",
      n8n: "unknown",
      executionBoundary: "unknown",
    });
  });

  it("treats direct execution and indexed secrets as critical boundary failures", () => {
    const unsafe: IntegrationStatus = {
      ...verifiedStatus,
      rag: { ...verifiedStatus.rag, secretsIndexed: true },
      n8n: { ...verifiedStatus.n8n, canExecute: true },
    };
    const states = getIntegrationRuntimeStates(unsafe, false, false);

    assert.equal(states.rag, "critical");
    assert.equal(states.n8n, "critical");
    assert.equal(states.executionBoundary, "critical");
  });

  it("distinguishes configured services from verified live runtimes", () => {
    const configured: IntegrationStatus = {
      ...verifiedStatus,
      mcp: { ...verifiedStatus.mcp, state: "configured" },
      rag: { ...verifiedStatus.rag, secretScanStatus: "unknown" },
      n8n: { ...verifiedStatus.n8n, state: "configured" },
    };
    const states = getIntegrationRuntimeStates(configured, false, false);

    assert.equal(states.mcp, "warning");
    assert.equal(states.rag, "warning");
    assert.equal(states.n8n, "warning");
    assert.equal(states.executionBoundary, "healthy");
  });
});
