import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { App } from "@/types/appops";
import { getAppExternalUrl } from "./appDetailActions.ts";

const app = (overrides: Partial<App>): App => ({
  id: "widefrog",
  name: "Widefrog",
  status: "healthy",
  criticality: "medium",
  category: "media",
  protected: false,
  port: 1207,
  url: "",
  ...overrides,
} as App);

describe("getAppExternalUrl", () => {
  it("uses absolute http urls as-is", () => {
    assert.equal(getAppExternalUrl(app({ url: "http://198.18.10.150:1207" })), "http://198.18.10.150:1207");
  });

  it("builds a lab http url from host and port", () => {
    assert.equal(getAppExternalUrl(app({ url: "198.18.10.150" })), "http://198.18.10.150:1207");
  });

  it("returns null when no url is available", () => {
    assert.equal(getAppExternalUrl(app({ url: "" })), null);
  });
});
