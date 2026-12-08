import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildCommandActionFollowup } from "./commandActionFollowup.ts";

const plan = {
  intent: "container.restart",
  target: "widefrog",
};

describe("buildCommandActionFollowup", () => {
  it("links approval-required results to approvals, audit and job follow-up when references exist", () => {
    const view = buildCommandActionFollowup({
      success: false,
      decision: "approval_required",
      result: "approval_required",
      message: "Approval required.",
      approvalId: "apr_123",
      auditId: "aud_456",
      jobId: "job_789",
    }, plan);

    assert.equal(view.tone, "approval");
    assert.equal(view.title, "Approval handoff klaar");
    assert.deepEqual(view.links, [
      { label: "Open approvals", href: "/approvals?query=apr_123" },
      { label: "Open job", href: "/jobs?query=job_789" },
      { label: "Open audit", href: "/audit?query=aud_456" },
    ]);
  });

  it("keeps missing configuration actionable through setup", () => {
    const view = buildCommandActionFollowup({
      success: false,
      status: "missing_config",
      message: "Missing connector config.",
    }, plan);

    assert.equal(view.tone, "error");
    assert.equal(view.title, "Configuratie nodig");
    assert.deepEqual(view.links, [
      { label: "Open setup", href: "/setup?step=connectors" },
    ]);
  });

  it("uses audit as the default follow-up for successful actions without specific references", () => {
    const view = buildCommandActionFollowup({
      success: true,
      result: "success",
      message: "Done.",
    }, plan);

    assert.equal(view.tone, "success");
    assert.equal(view.title, "Actie verwerkt");
    assert.deepEqual(view.links, [
      { label: "Open audit", href: "/audit" },
    ]);
  });
});
