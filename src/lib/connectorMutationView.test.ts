import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildConnectorMutationFeedback, buildConnectorMutationKey } from "./connectorMutationView.ts";

describe("connectorMutationView", () => {
  it("builds stable mutation keys for bind and unbind operations", () => {
    assert.equal(buildConnectorMutationKey("bind", "sonarr", "dc-sonarr"), "bind:sonarr:dc-sonarr");
    assert.equal(buildConnectorMutationKey("unbind", "plex", "plex"), "unbind:plex:plex");
  });

  it("describes successful bind and unbind results without implying container mutation", () => {
    const bind = buildConnectorMutationFeedback({
      operation: "bind",
      connectorId: "sonarr",
      subjectName: "Sonarr",
      success: true,
      message: "ok",
    });
    const unbind = buildConnectorMutationFeedback({
      operation: "unbind",
      connectorId: "sonarr",
      subjectName: "Sonarr",
      success: true,
      message: "ok",
    });

    assert.equal(bind.tone, "success");
    assert.match(bind.title, /binding opgeslagen/i);
    assert.match(bind.description, /metadata-only/i);
    assert.equal(unbind.tone, "success");
    assert.match(unbind.title, /binding verwijderd/i);
  });

  it("keeps failed mutation feedback actionable", () => {
    const feedback = buildConnectorMutationFeedback({
      operation: "bind",
      connectorId: "deluge",
      subjectName: "Deluge",
      success: false,
      message: "Missing DELUGE_URL",
    });

    assert.equal(feedback.tone, "error");
    assert.match(feedback.title, /niet opgeslagen/i);
    assert.match(feedback.description, /Missing DELUGE_URL/);
  });
});
