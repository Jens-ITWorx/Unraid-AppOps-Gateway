import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildConnectorSaveFeedback, buildConnectorTestFeedback } from "./setupConnectorFeedback.ts";

describe("setupConnectorFeedback", () => {
  it("explains partial save without exposing secret values", () => {
    const feedback = buildConnectorSaveFeedback("nginx_proxy_manager", {
      hasSecret: true,
      missing: ["NPM_IDENTITY"],
    }, true);

    assert.equal(feedback.tone, "warning");
    assert.match(feedback.title, /deels opgeslagen/i);
    assert.match(feedback.description, /write-only/i);
    assert.deepEqual(feedback.requiredFields, ["NPM_IDENTITY"]);
  });

  it("turns Portainer endpoint errors into environment-id guidance", () => {
    const feedback = buildConnectorTestFeedback("portainer", {
      success: false,
      status: "endpoint_error",
      message: "Object not found",
      requiredFields: ["PORTAINER_ENDPOINT_ID"],
    });

    assert.equal(feedback.tone, "error");
    assert.equal(feedback.title, "Portainer endpoint niet gevonden");
    assert.match(feedback.description, /Environment\/Endpoint ID/);
  });

  it("turns Authentik 404 url errors into base-url guidance", () => {
    const feedback = buildConnectorTestFeedback("authentik", {
      success: false,
      status: "url_error",
      message: "HTTP 404",
      requiredFields: ["AUTHENTIK_URL"],
    });

    assert.equal(feedback.tone, "error");
    assert.match(feedback.title, /URL/);
    assert.match(feedback.description, /root\/base URL/);
  });

  it("describes successful tests as live connected without showing secrets", () => {
    const feedback = buildConnectorTestFeedback("plex", {
      success: true,
      status: "connected",
      connected: true,
    });

    assert.equal(feedback.tone, "success");
    assert.match(feedback.title, /live verbonden/i);
    assert.match(feedback.description, /verborgen/i);
  });
});
