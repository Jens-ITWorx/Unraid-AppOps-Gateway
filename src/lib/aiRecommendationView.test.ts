import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { getAiRecommendationActions } from "./aiRecommendationView.ts";

describe("getAiRecommendationActions", () => {
  it("uses review-only lifecycle labels for advisory AI recommendations", () => {
    const actions = getAiRecommendationActions();

    assert.deepEqual(actions.primary, { label: "Markeer reviewed", status: "applied" });
    assert.deepEqual(actions.secondary, { label: "Snooze", status: "snoozed" });
    assert.deepEqual(actions.destructive, { label: "Dismiss", status: "dismissed" });
    assert.equal(actions.executionCopyAllowed, false);
  });
});
