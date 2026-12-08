import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildSetupContextAlert } from "./setupContextView.ts";

describe("setupContextView", () => {
  it("returns no alert without load error", () => {
    assert.equal(buildSetupContextAlert(null), null);
  });

  it("describes partial connector context as retryable warning", () => {
    const alert = buildSetupContextAlert("Connector-bind context deels niet geladen. Basisstatus blijft bruikbaar.");

    assert.equal(alert?.tone, "warning");
    assert.equal(alert?.title, "Setup context deels geladen.");
    assert.equal(alert?.retryLabel, "Context opnieuw laden");
    assert.match(alert?.description || "", /basisstatus/i);
  });

  it("describes full setup context failures as error", () => {
    const alert = buildSetupContextAlert("Backend 500: Internal Server Error");

    assert.equal(alert?.tone, "error");
    assert.equal(alert?.title, "Setup context laden mislukt.");
    assert.equal(alert?.retryLabel, "Opnieuw proberen");
    assert.match(alert?.description || "", /Backend 500/);
  });
});
