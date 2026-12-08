import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildSecretEmptyState, buildSecretOwnerLink, filterSecrets } from "./secretOwnerLink.ts";

describe("buildSecretOwnerLink", () => {
  it("links known connector-owned secrets to the editable connector setup form", () => {
    assert.equal(buildSecretOwnerLink({ usedBy: ["radarr"] }), "/setup?step=connectors&connector=radarr");
    assert.equal(buildSecretOwnerLink({ usedBy: ["nginx_proxy_manager"] }), "/setup?step=connectors&connector=nginx_proxy_manager");
  });

  it("links Home Assistant notification secrets to notification channel settings", () => {
    assert.equal(buildSecretOwnerLink({ usedBy: ["notification_channel:home_assistant"] }), "/notifications");
  });

  it("falls back to setup for unknown or unassigned secret references", () => {
    assert.equal(buildSecretOwnerLink({ usedBy: [] }), "/setup");
    assert.equal(buildSecretOwnerLink({ usedBy: ["custom"] }), "/setup");
  });
});

describe("filterSecrets", () => {
  it("matches secret references by ref, name, owner and status without exposing values", () => {
    const rows = [
      { secretRef: "RADARR_API_KEY", name: "Radarr API key", hasSecret: true, status: "configured", usedBy: ["radarr"] },
      { secretRef: "NPM_SECRET", name: "NPM secret", hasSecret: false, status: "missing", usedBy: ["nginx_proxy_manager"] },
    ];

    assert.deepEqual(filterSecrets(rows, "radarr").map(secret => secret.secretRef), ["RADARR_API_KEY"]);
    assert.deepEqual(filterSecrets(rows, "nginx").map(secret => secret.secretRef), ["NPM_SECRET"]);
    assert.deepEqual(filterSecrets(rows, "missing").map(secret => secret.secretRef), ["NPM_SECRET"]);
    assert.deepEqual(filterSecrets(rows, "").map(secret => secret.secretRef), ["RADARR_API_KEY", "NPM_SECRET"]);
  });
});

describe("buildSecretEmptyState", () => {
  it("turns an unmatched secret query into safe setup and audit actions", () => {
    const state = buildSecretEmptyState({ totalSecrets: 4, visibleSecrets: 0, query: "SONARR_API_KEY" });

    assert.equal(state.title, "Geen secret-ref voor deze filter");
    assert.match(state.message, /SONARR_API_KEY/);
    assert.deepEqual(state.actions, [
      { label: "Toon alle secrets", href: "/secrets" },
      { label: "Open setup", href: "/setup" },
      { label: "Zoek in Audit", href: "/audit?query=SONARR_API_KEY" },
      { label: "AI Security Review", href: "/ai/security-reviewer?scope=secrets" },
    ]);
  });

  it("describes an empty vault without fabricating secret refs", () => {
    const state = buildSecretEmptyState({ totalSecrets: 0, visibleSecrets: 0, query: "" });

    assert.equal(state.title, "Nog geen secret references");
    assert.deepEqual(state.actions, [
      { label: "Open setup", href: "/setup" },
      { label: "AI Security Review", href: "/ai/security-reviewer?scope=secrets" },
    ]);
  });
});
