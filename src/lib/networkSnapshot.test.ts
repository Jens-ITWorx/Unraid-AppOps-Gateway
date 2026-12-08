import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { loadNetworkSnapshot, startNetworkSnapshotLoad } from "./networkSnapshot.ts";

const exposureRows = [
  { source: "reverse_proxy" as const, host: "auth.example.com", port: 443, protocol: "https" as const, protected: false, risk: "high" as const },
  { source: "reverse_proxy" as const, host: "plex.example.com", port: 443, protocol: "https" as const, protected: true, risk: "low" as const },
];

describe("loadNetworkSnapshot", () => {
  const client = () => ({
    getNpmProxyHosts: async () => ({ success: true, status: "ok", items: [], total: 0 }),
    getNpmCertificates: async () => ({ success: true, status: "ok", items: [], total: 0 }),
    getNpmAccessLists: async () => ({ success: true, status: "ok", items: [], total: 0 }),
    getNpmExposureSummary: async () => { throw new Error("summary unavailable"); },
    getNpmSecurityWarnings: async () => ({ success: true, status: "ok", items: [], total: 0 }),
    getAuthentikAuthCoverage: async () => { throw new Error("coverage unavailable"); },
    getAuthentikOutpostHealth: async () => ({ success: true, status: "warning", available: false, total: 0, embeddedExpected: true, items: [] }),
    getAuthentikSecurityWarnings: async () => ({ success: true, status: "ok", items: [], total: 0 }),
    getNetworkExposure: async () => exposureRows,
  });

  it("keeps checks enabled with explicit partial evidence when preference permission is denied", async () => {
    const snapshot = await loadNetworkSnapshot({ ...client(), getExposurePreferences: async () => { throw new Error("permission denied"); } });
    assert.equal(snapshot.preferences.nginxAccessListChecksEnabled, true);
    assert(snapshot.errors.some(error => error.source === "exposurePreferences"));
    assert.deepEqual(snapshot.exposureRows, exposureRows);
  });

  it("does not fetch access lists when their diagnostics are disabled", async () => {
    let accessListCalls = 0;
    const snapshot = await loadNetworkSnapshot({
      ...client(),
      getExposurePreferences: async () => ({ nginxAccessListChecksEnabled: false }),
      getNpmAccessLists: async () => { accessListCalls++; throw new Error("unused ACL endpoint"); },
    });
    assert.equal(accessListCalls, 0);
    assert.equal(snapshot.preferences.nginxAccessListChecksEnabled, false);
    assert(!snapshot.errors.some(error => error.source === "accessLists"));
    assert.equal(snapshot.exposureRows[0].risk, "high");
    assert.equal(snapshot.exposureRows[0].protected, false);
  });

  it("keeps canonical exposure rows when optional network detail calls fail", async () => {
    const snapshot = await loadNetworkSnapshot({
      getNpmProxyHosts: async () => {
        throw new Error("npm hosts temporarily unavailable");
      },
      getNpmCertificates: async () => ({ success: true, status: "ok", items: [], total: 0 }),
      getNpmAccessLists: async () => ({ success: true, status: "ok", items: [], total: 0 }),
      getNpmExposureSummary: async () => {
        throw new Error("summary temporarily unavailable");
      },
      getNpmSecurityWarnings: async () => ({ success: true, status: "ok", items: [], total: 0 }),
      getAuthentikAuthCoverage: async () => {
        throw new Error("auth coverage temporarily unavailable");
      },
      getAuthentikOutpostHealth: async () => ({ success: true, status: "warning", available: false, total: 0, embeddedExpected: true, items: [] }),
      getAuthentikSecurityWarnings: async () => ({ success: true, status: "ok", items: [], total: 0 }),
      getNetworkExposure: async () => exposureRows,
    });

    assert.equal(snapshot.partial, true);
    assert.deepEqual(snapshot.exposureRows, exposureRows);
    assert.equal(snapshot.hosts, null);
    assert(snapshot.errors.some((item) => item.source === "npmHosts"));
  });

  it("returns canonical exposure before slow optional details settle", async () => {
    const never = new Promise<never>(() => undefined);
    const started = startNetworkSnapshotLoad({
      getNpmProxyHosts: () => never,
      getNpmCertificates: () => never,
      getNpmAccessLists: () => never,
      getNpmExposureSummary: () => never,
      getNpmSecurityWarnings: () => never,
      getAuthentikAuthCoverage: () => never,
      getAuthentikOutpostHealth: () => never,
      getAuthentikSecurityWarnings: () => never,
      getNetworkExposure: async () => exposureRows,
    });

    const result = await Promise.race([
      started.then((value) => value.exposureRows),
      new Promise<"timeout">((resolve) => setTimeout(() => resolve("timeout"), 25)),
    ]);

    assert.deepEqual(result, exposureRows);
  });
});
