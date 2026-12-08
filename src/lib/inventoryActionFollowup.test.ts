import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildInventoryActionFollowUp } from "./inventoryActionFollowup.ts";

describe("buildInventoryActionFollowUp", () => {
  it("explains bulk import as AppOps metadata and links mapping follow-up", () => {
    const followUp = buildInventoryActionFollowUp({ kind: "bulk_import", success: true, count: 3 });

    assert.equal(followUp.tone, "success");
    assert.match(followUp.message, /3 item/);
    assert.match(followUp.message, /containers.*niet/i);
    assert.deepEqual(followUp.actions, [
      { label: "Bekijk mappings", href: "/inventory/mapping" },
      { label: "Open Apps", href: "/apps" },
      { label: "Open Operations Map", href: "/operations-map" },
    ]);
  });

  it("deep-links mapping saves to the app and dependency map", () => {
    const followUp = buildInventoryActionFollowUp({
      kind: "mapping_saved",
      success: true,
      appId: "nginx_proxy_manager",
      containerName: "NginxProxyManager",
    });

    assert.equal(followUp.title, "Mapping opgeslagen");
    assert.match(followUp.message, /Voice-write acties blijven uit/i);
    assert.deepEqual(followUp.actions.slice(0, 3), [
      { label: "Open app", href: "/apps/nginx_proxy_manager" },
      { label: "Bekijk mappings", href: "/inventory/mapping" },
      { label: "Open Operations Map", href: "/operations-map?query=nginx_proxy_manager" },
    ]);
  });

  it("routes drift incidents to incidents and audit without implying external mutation", () => {
    const followUp = buildInventoryActionFollowUp({
      kind: "drift_incident",
      success: true,
      driftId: "drift-1",
      incidentId: "inc-1",
    });

    assert.match(followUp.message, /muteert geen container/i);
    assert.deepEqual(followUp.actions, [
      { label: "Open incident", href: "/incidents?query=inc-1" },
      { label: "Bekijk drift", href: "/inventory/drift" },
      { label: "Zoek in Audit", href: "/audit?query=inventory.drift.create_incident" },
    ]);
  });
});
