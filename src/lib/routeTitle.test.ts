import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { flattenNavigationGroups } from "./navigationGroups.ts";
import { getRouteDocumentTitle, getRouteTitle } from "./routeTitle.ts";

describe("route titles", () => {
  it("gives every primary navigation route its canonical label", () => {
    for (const item of flattenNavigationGroups()) {
      assert.equal(getRouteTitle(item.path), item.label, item.path);
    }
  });

  it("names routed subflows and detail pages instead of falling back to a generic title", () => {
    assert.equal(getRouteTitle("/apps/nginx_proxy_manager"), "Applicatiedetail");
    assert.equal(getRouteTitle("/inventory/discovery"), "Inventory Discovery");
    assert.equal(getRouteTitle("/inventory/mapping"), "Inventory Mapping");
    assert.equal(getRouteTitle("/inventory/drift"), "Inventory Drift");
    assert.equal(getRouteTitle("/ai/recommendations"), "AI Recommendations");
    assert.equal(getRouteTitle("/ai/chat"), "AI Chat");
    assert.equal(getRouteTitle("/ai/tools"), "AI Tools");
    assert.equal(getRouteTitle("/setup"), "Setup");
    assert.equal(getRouteTitle("/operations-map/"), "Operations Map");
  });

  it("uses an honest not-found title and the shared product suffix", () => {
    assert.equal(getRouteTitle("/does-not-exist"), "Pagina niet gevonden");
    assert.equal(getRouteTitle("/settings/does-not-exist"), "Pagina niet gevonden");
    assert.equal(getRouteTitle("/apps/example/does-not-exist"), "Pagina niet gevonden");
    assert.equal(
      getRouteDocumentTitle("/integrations"),
      "MCP, RAG & n8n · Unraid AppOps Gateway",
    );
  });
});
