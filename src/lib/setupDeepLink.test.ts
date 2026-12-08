import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { parseSetupDeepLink } from "./setupDeepLink.ts";

describe("parseSetupDeepLink", () => {
  it("accepts known setup steps and connector ids", () => {
    const target = parseSetupDeepLink("step=connectors&connector=radarr");

    assert.deepEqual(target, {
      step: "connectors",
      connectorId: "radarr",
    });
  });

  it("ignores connector ids when the target step is not connectors", () => {
    const target = parseSetupDeepLink("step=review&connector=plex");

    assert.deepEqual(target, {
      step: "review",
    });
  });

  it("returns null for unknown steps", () => {
    assert.equal(parseSetupDeepLink("step=unknown&connector=plex"), null);
  });
});
