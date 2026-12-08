import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { AuditEvent, JobRun } from "@/types/appops";
import { buildLiveActivityFeedView } from "./liveActivityFeedView.ts";

const auditEvent = (overrides: Partial<AuditEvent>): AuditEvent => ({
  id: "audit-1",
  time: "2026-07-09T20:00:00.000Z",
  source: "manual",
  user: "operator",
  action: "container.restart",
  target: "widefrog",
  connector: "portainer",
  risk: "medium",
  policy: "allowed",
  result: "success",
  ...overrides,
});

const jobRun = (overrides: Partial<JobRun>): JobRun => ({
  id: "job-1",
  type: "action",
  status: "running",
  source: "manual",
  actionId: "container.restart",
  target: "widefrog",
  risk: "medium",
  policyDecision: "allowed",
  stepsJson: "[]",
  progress: 40,
  startedAt: "2026-07-09T20:01:00.000Z",
  ...overrides,
});

describe("buildLiveActivityFeedView", () => {
  it("combines audit events and jobs as a newest-first live feed", () => {
    const view = buildLiveActivityFeedView({
      audits: [
        auditEvent({ id: "audit-old", time: "2026-07-09T19:59:00.000Z", action: "setup.reconcile", target: "setup" }),
      ],
      jobs: [
        jobRun({ id: "job-new", startedAt: "2026-07-09T20:02:00.000Z", actionId: "stack.redeploy", target: "media" }),
      ],
      limit: 2,
    });

    assert.deepEqual(view.rows.map((row) => row.id), ["job-job-new", "audit-audit-old"]);
    assert.equal(view.rows[0].title, "Job running");
    assert.equal(view.rows[0].subtitle, "stack.redeploy on media");
    assert.equal(view.rows[1].title, "Audit success");
    assert.equal(view.rows[1].subtitle, "setup.reconcile on setup");
  });

  it("keeps empty and failed sources explicit without fabricating system output", () => {
    const view = buildLiveActivityFeedView({
      audits: [],
      jobs: [],
      auditError: "Backend 500",
      jobsError: null,
    });

    assert.equal(view.rows.length, 0);
    assert.match(view.emptyTitle, /Geen live activiteit/i);
    assert.match(view.emptyMessage, /Audit laden mislukt: Backend 500/i);
    assert.doesNotMatch(view.emptyMessage, /CPU 24|Health check|Cleaning up old logs/i);
  });

  it("does not expose raw HTML or JSON parser details as operator copy", () => {
    const view = buildLiveActivityFeedView({
      audits: [],
      jobs: [],
      auditError: "Unexpected token '<', \"<!doctype\" is not valid JSON",
      jobsError: null,
    });

    assert.match(view.emptyMessage, /backendbron reageerde niet met geldige API-data/i);
    assert.doesNotMatch(view.emptyMessage, /doctype|unexpected token/i);
  });
});
