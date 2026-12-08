import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildAuditEventDetailView } from "./auditEventDetailView.ts";

describe("auditEventDetailView", () => {
  it("builds summary rows and sections from an audit event", () => {
    const view = buildAuditEventDetailView({
      id: "audit-1",
      time: "2026-07-08T10:00:00Z",
      source: "manual",
      user: "operator",
      action: "container.restart",
      target: "sonarr",
      connector: "portainer",
      risk: "medium",
      policy: "approval_required",
      result: "success",
      duration: "220ms",
      details: {
        reason: "Restart requested after health warning.",
        plan: ["Check policy", "Restart container"],
        postChecks: ["Container running", "Health healthy"],
        beforeState: "unhealthy",
        afterState: "running",
        metadata: {
          jobId: "job-1",
          auditEventId: "audit-1",
        },
      },
    });

    assert.deepEqual(view.summaryRows.map(row => row.label), ["Action", "Target", "Result", "Policy", "Risk", "Source"]);
    assert.equal(view.reason, "Restart requested after health warning.");
    assert.deepEqual(view.plan, ["Check policy", "Restart container"]);
    assert.deepEqual(view.postChecks, ["Container running", "Health healthy"]);
    assert.equal(view.stateTransition?.before, "unhealthy");
    assert.equal(view.stateTransition?.after, "running");
    assert.equal(view.metadata.jobId, "job-1");
    assert.equal(view.metadata.connector, "portainer");
  });

  it("omits empty optional sections without fabricating data", () => {
    const view = buildAuditEventDetailView({
      id: "audit-2",
      time: "2026-07-08T10:00:00Z",
      source: "system",
      user: "appops",
      action: "approval.rejected",
      target: "appops-smoke-approval",
      connector: "approval",
      risk: "low",
      policy: "blocked",
      result: "blocked",
    });

    assert.equal(view.reason, "No reason provided.");
    assert.equal(view.plan.length, 0);
    assert.equal(view.postChecks.length, 0);
    assert.equal(view.stateTransition, null);
    assert.equal(view.metadata.auditEventId, "audit-2");
  });

  it("redacts sensitive metadata keys before display", () => {
    const view = buildAuditEventDetailView({
      id: "audit-3",
      time: "2026-07-08T10:00:00Z",
      source: "manual",
      user: "operator",
      action: "setup.test.connector",
      target: "home_assistant",
      connector: "home_assistant",
      risk: "low",
      policy: "allowed",
      result: "failed",
      details: {
        metadata: {
          token: "secret-token",
          nested: { apiKey: "secret-key", url: "http://server.local" },
        },
      },
    });

    assert.equal(view.metadata.token, "[REDACTED]");
    assert.deepEqual(view.metadata.nested, { apiKey: "[REDACTED]", url: "http://server.local" });
  });
});
