import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildJobCancelFollowup } from "./jobCancelFollowup.ts";

describe("jobCancelFollowup", () => {
  it("builds a persistent success handoff with concrete job and audit links", () => {
    const followup = buildJobCancelFollowup(
      {
        id: "job-1",
        actionId: "container.restart",
        target: "sonarr",
        auditEventId: "audit-original",
      },
      {
        success: true,
        result: "success",
        message: "Cancel requested.",
        auditId: "audit-cancel",
        jobId: "job-1",
      },
    );

    assert.equal(followup.tone, "success");
    assert.equal(followup.title, "Cancel aangevraagd");
    assert.match(followup.message, /geen externe rollback/i);
    assert.deepEqual(followup.links, [
      { label: "Open job", href: "/jobs?query=job-1" },
      { label: "Open audit", href: "/audit?query=audit-cancel" },
    ]);
  });

  it("falls back to existing job references when cancel fails without new refs", () => {
    const followup = buildJobCancelFollowup(
      {
        id: "job-2",
        actionId: "stack.redeploy",
        target: "media",
        auditEventId: "audit-original",
      },
      {
        success: false,
        result: "failed",
        message: "Job is already terminal.",
      },
    );

    assert.equal(followup.tone, "error");
    assert.equal(followup.title, "Cancel niet uitgevoerd");
    assert.match(followup.message, /Job is already terminal/);
    assert.deepEqual(followup.links, [
      { label: "Open job", href: "/jobs?query=job-2" },
      { label: "Open audit", href: "/audit?query=audit-original" },
    ]);
  });
});
