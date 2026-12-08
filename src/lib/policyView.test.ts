import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { PolicyRule } from "../types/appops.ts";
import { buildPolicyEmptyState, filterPolicyRules } from "./policyView.ts";

const policy = (overrides: Partial<PolicyRule> = {}): PolicyRule => ({
  id: "policy-1",
  action: "container.restart",
  target: "widefrog",
  voice: "approval_required",
  manual: "allowed",
  confirmation: true,
  risk: "medium",
  reason: "Restart requires operator context.",
  ...overrides,
});

describe("filterPolicyRules", () => {
  it("matches policy rows by query, risk, source and decision", () => {
    const rows = [
      policy(),
      policy({
        id: "policy-2",
        action: "volume.delete",
        target: "postgres-data",
        voice: "blocked",
        manual: "blocked",
        risk: "critical",
        reason: "Data loss prevention policy.",
      }),
    ];

    assert.deepEqual(
      filterPolicyRules(rows, { query: "postgres", risk: "all", source: "all", decision: "blocked" }).map(item => item.id),
      ["policy-2"],
    );
    assert.deepEqual(
      filterPolicyRules(rows, { query: "restart", risk: "medium", source: "voice", decision: "approval_required" }).map(item => item.id),
      ["policy-1"],
    );
    assert.deepEqual(
      filterPolicyRules(rows, { query: "", risk: "critical", source: "manual", decision: "allowed" }).map(item => item.id),
      [],
    );
  });
});

describe("buildPolicyEmptyState", () => {
  it("builds focused handoff links for unmatched policy queries", () => {
    const state = buildPolicyEmptyState({
      totalPolicies: 12,
      visiblePolicies: 0,
      query: "deluge",
      risk: "all",
      source: "voice",
      decision: "blocked",
    });

    assert.equal(state.title, "Geen policies voor deze filter");
    assert.match(state.message, /deluge/);
    assert.deepEqual(state.actions, [
      { label: "Toon alle policies", href: "/policies" },
      { label: "Simuleer in Command Center", href: "/command-center?query=deluge" },
      { label: "Zoek in Audit", href: "/audit?query=deluge" },
      { label: "Open Safety Center", href: "/safety" },
    ]);
  });

  it("keeps a fully empty policy matrix explicit and non-mutating", () => {
    const state = buildPolicyEmptyState({
      totalPolicies: 0,
      visiblePolicies: 0,
      query: "",
      risk: "all",
      source: "all",
      decision: "all",
    });

    assert.equal(state.title, "Geen policies geladen");
    assert.deepEqual(state.actions, [
      { label: "Command Center", href: "/command-center" },
      { label: "Open Safety Center", href: "/safety" },
    ]);
  });
});
