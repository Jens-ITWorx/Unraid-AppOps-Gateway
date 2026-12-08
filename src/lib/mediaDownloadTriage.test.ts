import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildMediaDownloadTriage } from "./mediaDownloadTriage.ts";

describe("buildMediaDownloadTriage", () => {
  it("describes stalled downloads as approval-aware and no-delete-with-data", () => {
    const triage = buildMediaDownloadTriage({
      stalledCount: 2,
      activeCount: 1,
      failedWidefrogJobs: 0,
      warnings: ["Deluge has stalled downloads"],
    });

    assert.equal(triage.tone, "warning");
    assert.match(triage.title, /2 stalled/i);
    assert.match(triage.description, /approval/i);
    assert.match(triage.description, /delete-with-data blijft geblokkeerd/i);
    assert.deepEqual(triage.links, [
      { label: "Open Deluge", href: "/apps/deluge" },
      { label: "Open Planner", href: "/ai/remediation-planner" },
    ]);
  });

  it("keeps a healthy queue as read-only observation", () => {
    const triage = buildMediaDownloadTriage({
      stalledCount: 0,
      activeCount: 3,
      failedWidefrogJobs: 0,
      warnings: [],
    });

    assert.equal(triage.tone, "healthy");
    assert.match(triage.description, /read-only/i);
    assert.deepEqual(triage.links, [{ label: "Open Deluge", href: "/apps/deluge" }]);
  });
});
