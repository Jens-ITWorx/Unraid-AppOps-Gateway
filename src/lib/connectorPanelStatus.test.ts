import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { connectorPanelStatus } from "./connectorPanelStatus.ts";

describe("connectorPanelStatus", () => {
  it("does not present unloaded connector health as missing config", () => {
    assert.equal(connectorPanelStatus(undefined), "checking");
    assert.equal(connectorPanelStatus(null), "checking");
  });

  it("maps connected health to the shared healthy chip state", () => {
    assert.equal(connectorPanelStatus("connected"), "healthy");
  });

  it("keeps real connector failure states visible", () => {
    assert.equal(connectorPanelStatus("missing_config"), "missing_config");
    assert.equal(connectorPanelStatus("auth_failed"), "auth_failed");
    assert.equal(connectorPanelStatus("unreachable"), "unreachable");
  });
});
