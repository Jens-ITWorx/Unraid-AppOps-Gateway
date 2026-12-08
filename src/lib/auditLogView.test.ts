import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { AuditEvent } from "@/types/appops";
import { buildAuditEmptyState, DEFAULT_AUDIT_LIMIT, filterAuditLogs, getVisibleAuditLogs } from "./auditLogView.ts";

const event = (index: number): AuditEvent => ({
  id: `audit-${index}`,
  time: new Date(2026, 0, index + 1).toISOString(),
  user: "setup",
  source: "manual",
  action: `setup.test.${index}`,
  target: "portainer",
  result: "success",
  policy: "allowed",
  risk: "low",
  connector: "setup",
});

describe("getVisibleAuditLogs", () => {
  it("limits unfiltered audit rows by default", () => {
    const rows = Array.from({ length: DEFAULT_AUDIT_LIMIT + 25 }, (_, index) => event(index));

    assert.equal(getVisibleAuditLogs(rows, { expanded: false }).length, DEFAULT_AUDIT_LIMIT);
  });

  it("keeps all rows available after explicit expansion", () => {
    const rows = Array.from({ length: DEFAULT_AUDIT_LIMIT + 25 }, (_, index) => event(index));

    assert.equal(getVisibleAuditLogs(rows, { expanded: true }).length, DEFAULT_AUDIT_LIMIT + 25);
  });
});

describe("filterAuditLogs", () => {
  it("matches event id, action, target, user and detail metadata", () => {
    const rows = [
      event(1),
      {
        ...event(2),
        id: "audit-real-id",
        action: "approval.rejected",
        target: "appops-smoke-approval",
        details: { reason: "Operator rejected smoke approval.", metadata: { approvalId: "appr-real-id" } },
      },
    ];

    assert.deepEqual(filterAuditLogs(rows, { query: "audit-real-id", source: "all" }).map(row => row.id), ["audit-real-id"]);
    assert.deepEqual(filterAuditLogs(rows, { query: "appr-real-id", source: "all" }).map(row => row.id), ["audit-real-id"]);
    assert.deepEqual(filterAuditLogs(rows, { query: "setup.test.1", source: "manual" }).map(row => row.id), ["audit-1"]);
  });
});

describe("buildAuditEmptyState", () => {
  it("explains empty query results with reset and related jobs actions", () => {
    const state = buildAuditEmptyState({ totalLogs: 25, filteredLogs: 0, query: "job-123", source: "all" });

    assert.equal(state.title, "Geen audit-events voor deze filter");
    assert.match(state.message, /job-123/);
    assert.deepEqual(state.actions, [
      { label: "Wis filter", href: "/audit" },
      { label: "Zoek in Jobs", href: "/jobs?query=job-123" },
    ]);
  });

  it("does not offer a jobs link for source-only filters", () => {
    const state = buildAuditEmptyState({ totalLogs: 25, filteredLogs: 0, query: "", source: "voice" });

    assert.equal(state.title, "Geen audit-events voor deze bron");
    assert.deepEqual(state.actions, [{ label: "Toon alle bronnen", href: "/audit" }]);
  });

  it("describes a completely empty audit log without fabricating follow-up links", () => {
    const state = buildAuditEmptyState({ totalLogs: 0, filteredLogs: 0, query: "", source: "all" });

    assert.equal(state.title, "Nog geen audit-events");
    assert.deepEqual(state.actions, []);
  });
});
