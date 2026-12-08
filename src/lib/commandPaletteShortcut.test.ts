import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { isCommandPaletteShortcut } from "./commandPaletteShortcut.ts";

describe("isCommandPaletteShortcut", () => {
  it("accepts Ctrl+K and Meta+K regardless of key casing", () => {
    assert.equal(isCommandPaletteShortcut({ key: "k", ctrlKey: true, metaKey: false }), true);
    assert.equal(isCommandPaletteShortcut({ key: "K", ctrlKey: false, metaKey: true }), true);
  });

  it("rejects plain K or unrelated shortcuts", () => {
    assert.equal(isCommandPaletteShortcut({ key: "k", ctrlKey: false, metaKey: false }), false);
    assert.equal(isCommandPaletteShortcut({ key: "j", ctrlKey: true, metaKey: false }), false);
  });
});
