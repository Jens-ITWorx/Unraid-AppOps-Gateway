import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildNpmAppDetailLoadState } from "./npmAppDetailLoadState.ts";
import type { NpmHealth, NpmProxyHosts } from "../types/appops.ts";

const health: NpmHealth = {
  success: true,
  status: "connected",
  message: "connected",
  url: "http://npm.local",
  proxyHostCount: 1,
  certificateCount: 0,
};

const proxyHosts: NpmProxyHosts = {
  success: true,
  status: "ok",
  message: "proxy_hosts_ok",
  total: 1,
  items: [
    {
      id: 1,
      domainNames: ["app.example.com"],
      forwardHost: "198.18.1.10",
      forwardPort: 8080,
      forwardScheme: "http",
      enabled: true,
      sslForced: true,
      http2Support: true,
      hstsEnabled: false,
      certificateId: null,
      accessListId: null,
      blockExploits: true,
      cachingEnabled: false,
      websocketSupport: true,
      locationsCount: 0,
      meta: {},
    },
  ],
};

describe("npmAppDetailLoadState", () => {
  it("keeps proxy hosts and health when optional NPM detail reads fail", () => {
    const state = buildNpmAppDetailLoadState({
      healthResult: { status: "fulfilled", value: health },
      hostsResult: { status: "fulfilled", value: proxyHosts },
      certificatesResult: { status: "rejected", reason: new Error("certificates failed") },
      expiringResult: { status: "rejected", reason: new Error("expiring failed") },
      accessListsResult: { status: "rejected", reason: new Error("access lists failed") },
      exposureResult: { status: "rejected", reason: new Error("exposure failed") },
      warningsResult: { status: "rejected", reason: new Error("warnings failed") },
    });

    assert.equal(state.health?.status, "connected");
    assert.equal(state.proxyHosts?.items.length, 1);
    assert.equal(state.exposure?.totalProxyHosts, 1);
    assert.match(state.warningMessage || "", /deels geladen/i);
  });
});
