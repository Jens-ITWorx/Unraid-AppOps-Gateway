import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { isIgnorableLoadError } from "./ignoredLoadError.ts";

describe("isIgnorableLoadError", () => {
  it("treats browser abort noise as ignorable", () => {
    assert.equal(isIgnorableLoadError(new DOMException("The operation was aborted.", "AbortError")), true);
  });

  it("keeps real backend and network errors visible", () => {
    assert.equal(isIgnorableLoadError(new Error("Backend 500: Request failed")), false);
    assert.equal(isIgnorableLoadError(new Error("Failed to fetch")), false);
    assert.equal(isIgnorableLoadError(new Error("signal is aborted without reason")), false);
  });
});
