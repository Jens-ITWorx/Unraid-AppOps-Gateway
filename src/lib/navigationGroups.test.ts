import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  findActiveNavigationGroup,
  flattenNavigationGroups,
  isNavigationActive,
  isNavigationItemActive,
  navigationGroups,
} from "./navigationGroups.ts";

const expectedRoutes = [
  "/",
  "/command-center",
  "/jobs",
  "/apps",
  "/containers",
  "/stacks",
  "/deployments",
  "/runner-fleet",
  "/inventory",
  "/operations-map",
  "/unraid",
  "/vms",
  "/storage",
  "/network",
  "/media-pipeline",
  "/safety",
  "/incidents",
  "/policies",
  "/approvals",
  "/audit",
  "/playbooks",
  "/notifications",
  "/ai",
  "/ai/security-reviewer",
  "/ai/remediation-planner",
  "/integrations",
  "/voice",
  "/connectors",
  "/secrets",
  "/settings",
];

describe("navigationGroups", () => {
  it("keeps all primary routes present exactly once", () => {
    const routes = flattenNavigationGroups().map((item) => item.path);

    assert.deepEqual([...routes].sort(), [...expectedRoutes].sort());
    assert.equal(new Set(routes).size, routes.length);
  });

  it("keeps operational groups scan-friendly", () => {
    assert.deepEqual(navigationGroups.map((group) => group.label), [
      "Core",
      "Infrastructure",
      "Host & Storage",
      "Exposure & Media",
      "Safety & Governance",
      "AI & Automation",
      "Configuration",
    ]);
    assert.ok(navigationGroups.every((group) => group.items.length <= 7));
  });

  it("activates nested route detail pages under the owning nav item", () => {
    assert.equal(isNavigationItemActive("/apps/radarr", "/apps"), true);
    assert.equal(isNavigationItemActive("/ai/security-reviewer", "/ai/security-reviewer"), true);
    assert.equal(isNavigationItemActive("/ai/security-reviewer", "/ai"), true);
    assert.equal(isNavigationItemActive("/settings", "/"), false);
    const aiManager = navigationGroups.find((group) => group.label === "AI & Automation")?.items[0];
    assert.ok(aiManager);
    assert.equal(isNavigationActive("/ai/security-reviewer", { ...aiManager }), false);
    assert.equal(isNavigationActive("/ai", { ...aiManager }), true);
  });

  it("opens the owning group for nested app and AI routes", () => {
    assert.equal(findActiveNavigationGroup("/apps/radarr")?.label, "Infrastructure");
    assert.equal(findActiveNavigationGroup("/ai/remediation-planner")?.label, "AI & Automation");
    assert.equal(findActiveNavigationGroup("/")?.label, "Core");
  });
});
