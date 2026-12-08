import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { SafetyFinding } from "@/types/appops";
import { selectTopSafetyIssue } from "./overviewTopIssue.ts";

const finding = (overrides: Partial<SafetyFinding> = {}): SafetyFinding => ({
  id: "finding-medium",
  title: "Medium issue",
  description: "Medium issue description",
  severity: "medium",
  category: "connectors",
  affectedResources: ["npm"],
  evidence: [],
  suggestedActions: [],
  source: "Safety Center",
  status: "open",
  ...overrides,
});

describe("selectTopSafetyIssue", () => {
  it("selects the highest-severity open finding", () => {
    const result = selectTopSafetyIssue([
      finding({ id: "low", severity: "low", title: "Low issue" }),
      finding({ id: "high", severity: "high", title: "High issue" }),
      finding({ id: "medium", severity: "medium", title: "Medium issue" }),
    ]);

    assert.equal(result?.id, "high");
  });

  it("ignores findings that are not open", () => {
    const result = selectTopSafetyIssue([
      finding({ id: "critical-dismissed", severity: "critical", status: "dismissed" }),
      finding({ id: "critical-acknowledged", severity: "critical", status: "acknowledged" }),
      finding({ id: "medium-open", severity: "medium", status: "open" }),
    ]);

    assert.equal(result?.id, "medium-open");
  });

  it("returns null when there are no open findings", () => {
    const result = selectTopSafetyIssue([
      finding({ id: "resolved", severity: "critical", status: "resolved" }),
    ]);

    assert.equal(result, null);
  });
});
