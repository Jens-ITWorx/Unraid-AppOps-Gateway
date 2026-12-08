import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildInventoryLedgerPosture } from "./inventoryLedgerView.ts";

describe("buildInventoryLedgerPosture", () => {
  it("marks inventory as a stale review snapshot when live containers and review records differ", () => {
    const posture = buildInventoryLedgerPosture({
      liveContainerCount: 76,
      reviewRecordCount: 184,
      latestRunContainersFound: 184,
      liveError: null,
    });

    assert.equal(posture.state, "stale_snapshot");
    assert.equal(posture.tone, "warning");
    assert.equal(posture.liveContainerCountLabel, "76 live");
    assert.equal(posture.reviewRecordCountLabel, "184 review records");
    assert.match(posture.message, /reviewledger/i);
    assert.match(posture.message, /Run Discovery/i);
  });

  it("marks inventory aligned when the review ledger matches the live runtime count", () => {
    const posture = buildInventoryLedgerPosture({
      liveContainerCount: 76,
      reviewRecordCount: 76,
      latestRunContainersFound: 76,
      liveError: null,
    });

    assert.equal(posture.state, "aligned");
    assert.equal(posture.tone, "success");
    assert.match(posture.message, /aligned/i);
  });

  it("keeps the review ledger usable when live runtime comparison cannot load", () => {
    const posture = buildInventoryLedgerPosture({
      liveContainerCount: null,
      reviewRecordCount: 184,
      latestRunContainersFound: 184,
      liveError: "Backend 500",
    });

    assert.equal(posture.state, "partial");
    assert.equal(posture.tone, "info");
    assert.equal(posture.liveContainerCountLabel, "live onbekend");
    assert.match(posture.message, /Containers/i);
    assert.match(posture.message, /bruikbaar/i);
  });
});
