import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { normalizeCommandCenterQuery } from "./commandCenterQuery.ts";

describe("normalizeCommandCenterQuery", () => {
  it("turns deep-link query params into safe command center input text", () => {
    assert.equal(normalizeCommandCenterQuery("  deluge stalled downloads  "), "deluge stalled downloads");
    assert.equal(normalizeCommandCenterQuery(null), "");
    assert.equal(normalizeCommandCenterQuery(""), "");
  });

  it("caps very long handoff queries before they enter the command input", () => {
    const value = "x".repeat(240);
    assert.equal(normalizeCommandCenterQuery(value).length, 120);
  });
});
