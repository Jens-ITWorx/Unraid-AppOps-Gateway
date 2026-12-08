import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { formatUptimeLabel } from "./systemSummaryView.ts";

describe("formatUptimeLabel", () => {
  it("turns an ISO boot timestamp into a compact duration", () => {
    const now = Date.parse("2026-07-12T22:05:00.000Z");
    assert.equal(formatUptimeLabel("2026-07-12T19:41:00.000Z", now), "2u 24m");
  });

  it("supports uptime seconds without presenting them as a timestamp", () => {
    assert.equal(formatUptimeLabel(277200), "3d 5u");
  });

  it("keeps missing and unexpected values compact", () => {
    assert.equal(formatUptimeLabel("unknown"), "n.v.t.");
    assert.equal(formatUptimeLabel("unexpected-long-runtime-value"), "unexpected-lo…");
  });
});
