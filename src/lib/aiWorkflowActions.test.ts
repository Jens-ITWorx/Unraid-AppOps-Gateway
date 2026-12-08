import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { canRunFindingAction, canRunRecommendationAction, canRunRemediationPlanAction } from "./aiWorkflowActions.ts";

describe("ai workflow action guards", () => {
  it("prevents repeated finding state transitions", () => {
    assert.equal(canRunFindingAction("open", "acknowledge"), true);
    assert.equal(canRunFindingAction("acknowledged", "acknowledge"), false);
    assert.equal(canRunFindingAction("dismissed", "plan"), false);
  });

  it("keeps recommendation actions status-aware", () => {
    assert.equal(canRunRecommendationAction("open", "snooze"), true);
    assert.equal(canRunRecommendationAction("snoozed", "snooze"), false);
    assert.equal(canRunRecommendationAction("accepted", "accept"), false);
    assert.equal(canRunRecommendationAction("dismissed", "plan"), false);
  });

  it("only creates approval proposals after review", () => {
    assert.equal(canRunRemediationPlanAction("draft", "review"), true);
    assert.equal(canRunRemediationPlanAction("draft", "proposal"), false);
    assert.equal(canRunRemediationPlanAction("reviewed", "proposal"), true);
    assert.equal(canRunRemediationPlanAction("dismissed", "dry_run"), false);
  });
});
