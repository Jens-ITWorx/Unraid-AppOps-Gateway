import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildActionResultFeedback, isApprovalRequiredActionResult } from "./actionResultStatus.ts";

describe("isApprovalRequiredActionResult", () => {
  it("recognizes approval-required decisions from all action result fields", () => {
    assert.equal(isApprovalRequiredActionResult({ decision: "approval_required" }), true);
    assert.equal(isApprovalRequiredActionResult({ policy_decision: "approval_required" }), true);
    assert.equal(isApprovalRequiredActionResult({ result: "approval_required" }), true);
  });

  it("does not mark allowed or failed results as approval-required", () => {
    assert.equal(isApprovalRequiredActionResult({ decision: "allowed", policy_decision: "allowed", result: "success" }), false);
    assert.equal(isApprovalRequiredActionResult({ decision: "blocked", policy_decision: "blocked", result: "failed" }), false);
  });
});

describe("buildActionResultFeedback", () => {
  it("summarizes approval requests with approval and audit references", () => {
    assert.deepEqual(buildActionResultFeedback({
      success: false,
      result: "approval_required",
      approvalId: "apr_123",
      auditId: "aud_456",
      message: "Approval aangemaakt.",
    }, {
      success: "Restart gestart.",
      approval: "Restart approval aangevraagd.",
      failure: "Restart mislukt.",
    }), {
      tone: "approval",
      message: "Approval aangemaakt. Approval: apr_123. Audit: aud_456.",
    });
  });

  it("treats successful approval creation as approval feedback, not execution success", () => {
    assert.deepEqual(buildActionResultFeedback({
      success: true,
      result: "approval_requested",
      approvalId: "apr_789",
      message: "Approval request created.",
    }, {
      success: "Actie uitgevoerd.",
      approval: "Approval aangevraagd.",
      failure: "Actie mislukt.",
    }), {
      tone: "approval",
      message: "Approval request created. Approval: apr_789.",
    });
  });

  it("uses safe fallback copy for failed actions without leaking raw details", () => {
    assert.deepEqual(buildActionResultFeedback({
      success: false,
      result: "failed",
      message: "",
      details: { token: "secret-value" },
    }, {
      success: "Actie gestart.",
      approval: "Approval aangevraagd.",
      failure: "Actie mislukt.",
    }), {
      tone: "error",
      message: "Actie mislukt.",
    });
  });
});
