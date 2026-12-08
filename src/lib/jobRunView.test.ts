import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildJobRunView, filterJobRuns, formatJobDuration, parseJobSteps } from "./jobRunView.ts";

describe("jobRunView", () => {
  it("parses job step json defensively", () => {
    assert.deepEqual(parseJobSteps('["policy", "execute", 3]'), ["policy", "execute", "3"]);
    assert.deepEqual(parseJobSteps("{not json"), []);
    assert.deepEqual(parseJobSteps("{}"), []);
  });

  it("formats job duration for compact operator display", () => {
    assert.equal(formatJobDuration(undefined), "n/a");
    assert.equal(formatJobDuration(12_400), "12s");
    assert.equal(formatJobDuration(125_000), "2m 5s");
  });

  it("filters jobs by id, action, target and audit reference", () => {
    const jobs = [
      { id: "job-1", status: "running" as const, actionId: "container.restart", target: "sonarr", auditEventId: "audit-1" },
      { id: "job-2", status: "succeeded" as const, actionId: "stack.redeploy", target: "auth-stack", auditEventId: "audit-2" },
    ];

    assert.deepEqual(filterJobRuns(jobs, "sonarr").map(job => job.id), ["job-1"]);
    assert.deepEqual(filterJobRuns(jobs, "audit-2").map(job => job.id), ["job-2"]);
    assert.deepEqual(filterJobRuns(jobs, "").map(job => job.id), ["job-1", "job-2"]);
  });

  const jobsByStatus = [
    { id: "job-queued", status: "queued" as const, actionId: "container.restart", target: "sonarr", auditEventId: "audit-queued" },
    { id: "job-running", status: "running" as const, actionId: "stack.redeploy", target: "media" },
    { id: "job-failed", status: "failed" as const, actionId: "container.restart", target: "SONARR", auditEventId: "audit-failed" },
    { id: "job-succeeded", status: "succeeded" as const, actionId: "container.restart", target: "sonarr", auditEventId: "audit-succeeded" },
    { id: "job-cancelled", status: "cancelled" as const, actionId: "stack.redeploy", target: "media" },
  ];

  it("shows only failed jobs when the Failed filter is selected", () => {
    assert.deepEqual(filterJobRuns(jobsByStatus, "", "failed").map(job => job.id), ["job-failed"]);
  });

  it("keeps succeeded and cancelled jobs in Closed without including failed jobs", () => {
    assert.deepEqual(filterJobRuns(jobsByStatus, "", "closed").map(job => job.id), ["job-succeeded", "job-cancelled"]);
  });

  it("groups queued and running jobs under Open", () => {
    assert.deepEqual(filterJobRuns(jobsByStatus, "", "open").map(job => job.id), ["job-queued", "job-running"]);
  });

  it("combines text matching with the selected status filter", () => {
    assert.deepEqual(filterJobRuns(jobsByStatus, "  SoNaRr  ", "closed").map(job => job.id), ["job-succeeded"]);
    assert.deepEqual(filterJobRuns(jobsByStatus, "audit-failed", "closed"), []);
    assert.deepEqual(filterJobRuns(jobsByStatus, "audit-failed", "failed").map(job => job.id), ["job-failed"]);
  });

  it("restores all search matches after clearing a status filter", () => {
    assert.deepEqual(filterJobRuns(jobsByStatus, "sonarr", "all").map(job => job.id), ["job-queued", "job-failed", "job-succeeded"]);
    assert.deepEqual(filterJobRuns([], "", "failed"), []);
  });

  it("builds operator follow-up state for running jobs", () => {
    const view = buildJobRunView({
      id: "job-1",
      status: "running",
      actionId: "container.restart",
      target: "sonarr",
      auditEventId: "audit-1",
    });

    assert.equal(view.statusLabel, "Running");
    assert.equal(view.canCancel, true);
    assert.equal(view.terminal, false);
    assert.equal(view.auditHref, "/audit?query=audit-1");
    assert.match(view.operatorCopy, /loopt nog/i);
  });

  it("builds terminal follow-up state for failed and cancelled jobs", () => {
    const failed = buildJobRunView({
      id: "job-2",
      status: "failed",
      actionId: "container.restart",
      target: "radarr",
    });
    const cancelled = buildJobRunView({
      id: "job-3",
      status: "cancelled",
      actionId: "stack.redeploy",
      target: "media",
    });

    assert.equal(failed.canCancel, false);
    assert.equal(failed.terminal, true);
    assert.equal(failed.auditHref, "/audit?query=job-2");
    assert.match(failed.operatorCopy, /mislukt/i);
    assert.equal(cancelled.statusLabel, "Cancelled");
    assert.equal(cancelled.terminal, true);
    assert.match(cancelled.operatorCopy, /geannuleerd/i);
  });
});
