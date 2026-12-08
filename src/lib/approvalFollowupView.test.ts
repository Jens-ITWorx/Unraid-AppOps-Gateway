import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { ApprovalRequest } from "@/types/appops";
import { buildApprovalEmptyState, buildApprovalFollowupView, filterApprovals } from "./approvalFollowupView.ts";

const approval = (overrides: Partial<ApprovalRequest> = {}): ApprovalRequest => ({
  id: "appr-1",
  action: "container.restart",
  target: "sonarr",
  requester: "manual",
  source: "manual",
  risk: "medium",
  timestamp: "2026-07-08T08:00:00.000Z",
  expiresAt: "2026-07-08T08:30:00.000Z",
  context: "Restart Sonarr",
  affectedApps: ["sonarr"],
  reason: "Operator requested restart.",
  plan: ["Request approval", "Execute after approval"],
  status: "pending",
  ...overrides,
});

describe("buildApprovalFollowupView", () => {
  it("guides pending approvals to audit context, command center and jobs without implying execution", () => {
    const view = buildApprovalFollowupView(approval(), new Date("2026-07-08T08:10:00.000Z"));

    assert.equal(view.statusLabel, "Pending");
    assert.equal(view.expiryLabel, "Verloopt over 20m");
    assert.equal(view.canDecide, true);
    assert.equal(view.executionCopy, "Nog niet uitgevoerd. Goedkeuren of afwijzen schrijft audit en kan daarna een job opleveren als de actie een executor heeft.");
    assert.deepEqual(view.links.map(link => [link.label, link.href]), [
      ["Open Audit", "/audit"],
      ["Command Center", "/command-center"],
      ["Jobs", "/jobs"],
    ]);
  });

  it("uses real audit references after a decision and never fabricates audit ids", () => {
    const view = buildApprovalFollowupView(approval({
      id: "appr-2",
      status: "approved",
      auditId: "aud-real",
    }), new Date("2026-07-08T08:10:00.000Z"));

    assert.equal(view.statusLabel, "Approved");
    assert.equal(view.canDecide, false);
    assert.equal(view.auditReference, "aud-real");
    assert.deepEqual(view.links.map(link => [link.label, link.href]), [
      ["Open Audit", "/audit?query=aud-real"],
      ["Jobs", "/jobs"],
    ]);
  });

  it("turns expired pending approvals into non-decidable terminal guidance", () => {
    const view = buildApprovalFollowupView(approval(), new Date("2026-07-08T08:45:00.000Z"));

    assert.equal(view.status, "expired");
    assert.equal(view.statusLabel, "Expired");
    assert.equal(view.expiryLabel, "Verlopen 15m geleden");
    assert.equal(view.canDecide, false);
    assert.match(view.executionCopy, /geen actie uitgevoerd/i);
  });
});

describe("filterApprovals", () => {
  it("matches approval handoffs by id, action, target, audit and job references", () => {
    const rows = [
      approval({ id: "appr-sonarr", action: "container.restart", target: "sonarr", auditId: "aud-1", jobId: "job-1" }),
      approval({ id: "appr-radarr", action: "movie.add", target: "radarr", auditId: "aud-2", jobId: "job-2" }),
    ];

    assert.deepEqual(filterApprovals(rows, "job-2").map(row => row.id), ["appr-radarr"]);
    assert.deepEqual(filterApprovals(rows, "aud-1").map(row => row.id), ["appr-sonarr"]);
    assert.deepEqual(filterApprovals(rows, "movie.add").map(row => row.id), ["appr-radarr"]);
    assert.deepEqual(filterApprovals(rows, "").map(row => row.id), ["appr-sonarr", "appr-radarr"]);
  });
});

describe("buildApprovalEmptyState", () => {
  it("turns an unmatched handoff query into reset and investigation actions", () => {
    const state = buildApprovalEmptyState({ totalApprovals: 4, visibleApprovals: 0, query: "apr-missing" });

    assert.equal(state.title, "Geen approval voor deze handoff");
    assert.match(state.message, /apr-missing/);
    assert.deepEqual(state.actions, [
      { label: "Toon alle approvals", href: "/approvals" },
      { label: "Zoek in Audit", href: "/audit?query=apr-missing" },
      { label: "Zoek in Jobs", href: "/jobs?query=apr-missing" },
      { label: "Command Center", href: "/command-center" },
    ]);
  });

  it("describes an empty approvals queue without fabricating references", () => {
    const state = buildApprovalEmptyState({ totalApprovals: 0, visibleApprovals: 0, query: "" });

    assert.equal(state.title, "Geen openstaande approvals");
    assert.deepEqual(state.actions, [{ label: "Command Center", href: "/command-center" }]);
  });
});
