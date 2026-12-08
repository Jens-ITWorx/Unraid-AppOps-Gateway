import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildExposureWarningTriage } from "./exposureWarningTriage.ts";

describe("buildExposureWarningTriage", () => {
  it("routes NPM SSL warnings to manual NPM review without implying mutation", () => {
    const triage = buildExposureWarningTriage({
      type: "ssl_not_forced",
      severity: "warning",
      title: "open.example.com does not force SSL",
      evidence: ["open.example.com"],
      suggestedAction: "review_ssl_policy",
    }, "nginx_proxy_manager");

    assert.equal(triage.tone, "warning");
    assert.match(triage.description, /handmatige NPM review/i);
    assert.match(triage.description, /geen automatische wijziging/i);
    assert.deepEqual(triage.links[0], { label: "Open NPM app", href: "/apps/nginx_proxy_manager" });
  });

  it("routes Authentik coverage warnings to Authentik and planner follow-up", () => {
    const triage = buildExposureWarningTriage({
      type: "public_host_without_authentik",
      severity: "high",
      title: "open.example.com has no Authentik mapping",
      evidence: ["open.example.com"],
      suggestedAction: "map_host_to_authentik",
    }, "authentik");

    assert.equal(triage.tone, "critical");
    assert.match(triage.description, /Authentik dekking/i);
    assert.deepEqual(triage.links, [
      { label: "Open Authentik", href: "/apps/authentik" },
      { label: "Open Planner", href: "/ai/remediation-planner" },
    ]);
  });
});
