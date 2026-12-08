import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildExposureView, readExposureFilter, toggleExposureFilter, withExposureFilter } from "./exposureView.ts";
import type { NetworkExposure } from "../types/appops.ts";

const rows: NetworkExposure[] = [
  { source: "reverse_proxy", host: "safe.example.test", protocol: "https", port: 443, protected: true, risk: "low" },
  { source: "reverse_proxy", host: "open.example.test", protocol: "https", port: 443, protected: false, risk: "high" },
  { source: "reverse_proxy", host: "expired.example.test", protocol: "https", port: 443, protected: true, risk: "critical" },
];

describe("exposure filters", () => {
  it("filters canonical rows without changing full snapshot counts or risk", () => {
    const view = buildExposureView(rows, "protected");
    assert.deepEqual(view.rows.map(row => row.host), ["expired.example.test", "safe.example.test"]);
    assert.deepEqual(view.counts, { total: 3, protected: 2, highRisk: 2 });
    assert.deepEqual(buildExposureView(rows, "high-risk").rows.map(row => row.host), ["expired.example.test", "open.example.test"]);
    assert.equal(rows[1].protected, false);
    assert.equal(rows[1].risk, "high");
  });

  it("toggles a selected card off and allows switching cards", () => {
    assert.equal(toggleExposureFilter("protected", "protected"), "all");
    assert.equal(toggleExposureFilter("protected", "high-risk"), "high-risk");
    assert.equal(buildExposureView(rows, "all").rows.length, 3);
    assert.deepEqual(buildExposureView([], "high-risk").counts, { total: 0, protected: 0, highRisk: 0 });
  });

  it("restores filters from URL and preserves unrelated parameters on reset", () => {
    const original = new URLSearchParams("filter=protected&query=host");
    assert.equal(readExposureFilter(original), "protected");
    assert.equal(readExposureFilter(new URLSearchParams("filter=unknown")), "all");
    assert.equal(readExposureFilter(new URLSearchParams("filter=high-risk")), "high-risk");
    const updated = withExposureFilter(original, "high-risk");
    assert.equal(updated.get("query"), "host");
    assert.equal(updated.get("filter"), "high-risk");
    assert.equal(original.get("filter"), "protected");
    assert.equal(withExposureFilter(updated, "all").toString(), "query=host");
  });
});
