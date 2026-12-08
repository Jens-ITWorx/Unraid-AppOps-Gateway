import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildRouteLoadingState, routeLoadingKeys } from "./routeLoadingView.ts";

describe("buildRouteLoadingState", () => {
  it("keeps high-traffic live route loading copy explicit and non-empty", () => {
    for (const key of routeLoadingKeys) {
      const state = buildRouteLoadingState(key);

      assert.match(state.title, /laden/i);
      assert.ok(state.message.length > 30);
      assert.ok(state.facts.length >= 2);
      assert.equal(state.message.includes("0 "), false);
    }
  });

  it("describes each live source without implying mock or empty data", () => {
    assert.match(buildRouteLoadingState("apps").message, /canonical live app-catalogus/i);
    assert.match(buildRouteLoadingState("containers").message, /Portainer runtime/i);
    assert.match(buildRouteLoadingState("connectors").message, /Connectorregistry/i);
    assert.match(buildRouteLoadingState("inventory").message, /discoveryruns.*reviewrecords/i);
    assert.match(buildRouteLoadingState("operations_map").message, /dependencykaart/i);
    assert.match(buildRouteLoadingState("overview").message, /dashboard.*runtime/i);
    assert.match(buildRouteLoadingState("media_pipeline").message, /Sonarr.*Radarr.*Prowlarr.*Deluge.*Plex.*Tautulli/i);
    assert.match(buildRouteLoadingState("network").message, /NPM.*Authentik/i);
    assert.match(buildRouteLoadingState("storage").message, /Unraid.*Portainer/i);
    assert.match(buildRouteLoadingState("ai_security").message, /security.*secrets/i);
    assert.match(buildRouteLoadingState("ai_remediation").message, /remediation.*approval/i);
    assert.match(buildRouteLoadingState("audit").message, /audit.*events/i);
    assert.match(buildRouteLoadingState("approvals").message, /approval.*policy/i);
    assert.match(buildRouteLoadingState("jobs").message, /job.*audit/i);
    assert.match(buildRouteLoadingState("incidents").message, /incident/i);
    assert.match(buildRouteLoadingState("playbooks").message, /playbook.*read-only/i);
    assert.match(buildRouteLoadingState("policies").message, /policy/i);
    assert.match(buildRouteLoadingState("stacks").message, /Portainer.*stacks/i);
    assert.match(buildRouteLoadingState("unraid").message, /Unraid.*array/i);
    assert.match(buildRouteLoadingState("secrets").message, /write-only.*secret/i);
    assert.match(buildRouteLoadingState("notifications").message, /notification/i);
    assert.match(buildRouteLoadingState("voice").message, /Home Assistant.*voice/i);
    assert.match(buildRouteLoadingState("safety").message, /Safety.*signals/i);
    assert.match(buildRouteLoadingState("app_detail").message, /app.*connector/i);
    assert.match(buildRouteLoadingState("ai_dashboard").message, /AI.*overview/i);
    assert.match(buildRouteLoadingState("ai_recommendations").message, /recommendations/i);
    assert.match(buildRouteLoadingState("ai_tools").message, /AI tools/i);
  });
});
