import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildRemediationFollowupView } from "./remediationFollowupView.ts";
import type { RemediationApprovalProposal, RemediationDryRunResult, RemediationPlan } from "../types/appops.ts";

const basePlan: RemediationPlan = {
  id: "plan-1",
  title: "Review exposed service",
  description: "Review public exposure.",
  sourceType: "security_finding",
  sourceId: "finding-1",
  severity: "high",
  confidence: "high",
  status: "reviewed",
  affectedResources: ["nginx"],
  prerequisites: [],
  steps: [],
  verificationChecks: [],
  blockedActions: [],
  approvalRequirements: [],
  riskAssessment: "External exposure.",
  estimatedImpact: "Manual operator review.",
  rollbackNotes: "No automatic change.",
  auditPreview: "ai.remediation.plan.review",
  createdAt: "2026-07-08T00:00:00Z",
  updatedAt: "2026-07-08T00:00:00Z",
  executable: false,
};

describe("remediationFollowupView", () => {
  it("makes blocked dry-runs explicit and non-executing", () => {
    const dryRun: RemediationDryRunResult = {
      planId: "plan-1",
      status: "blocked",
      executed: false,
      reasons: ["Policy blocks destructive action"],
      prerequisites: [],
      unresolvedBlockers: ["container.restart"],
      blockedActions: [],
      approvalRequirements: [],
      verificationChecks: [],
      stepResults: [],
    };

    const view = buildRemediationFollowupView("dry_run", basePlan, { dryRun });

    assert.equal(view.tone, "error");
    assert.match(view.title, /geblokkeerd/i);
    assert.match(view.description, /geen externe systemen gewijzigd/i);
    assert.deepEqual(view.links[0], { label: "Open plan", href: "/ai/remediation-planner?plan=plan-1" });
  });

  it("describes review as metadata-only governance", () => {
    const view = buildRemediationFollowupView("review", basePlan);

    assert.equal(view.tone, "success");
    assert.match(view.description, /metadata-only/i);
    assert.match(view.safetyNote, /voert geen externe mutaties uit/i);
  });

  it("links approval proposals to the created approval draft", () => {
    const proposal: RemediationApprovalProposal = {
      planId: "plan-1",
      created: true,
      executed: false,
      approvalId: "approval-123",
      proposals: [
        {
          actionId: "container.restart",
          target: "nginx",
          reason: "Manual approval required",
          risk: "medium",
          policyDecision: "requires_approval",
        },
      ],
      message: "Approval proposal aangemaakt.",
    };

    const view = buildRemediationFollowupView("proposal", basePlan, { proposal });

    assert.equal(view.tone, "success");
    assert.match(view.description, /draft/i);
    assert.deepEqual(view.links[0], { label: "Open approval draft", href: "/approvals?query=approval-123" });
    assert.equal(view.links.some((link) => link.href === "/ai/security-reviewer"), true);
  });
});
