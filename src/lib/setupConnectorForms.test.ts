import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { ConnectorSettings } from "@/types/appops";
import { buildOptionalConnectorEditForm, emptyOptionalConnectorForm, mergeSafeConfigIntoOptionalForm } from "./setupConnectorForms.ts";

const settings = (overrides: Partial<ConnectorSettings> = {}): ConnectorSettings => ({
  connectorId: "authentik",
  configured: true,
  hasSecret: true,
  missing: [],
  safeConfig: {
    url: "http://198.18.10.10:9000",
    identity: "akadmin",
    verifyTls: false,
    outpostUrl: "https://auth.example/outpost.goauthentik.io",
    expectEmbeddedOutpost: true,
  },
  ...overrides,
});

describe("setup connector forms", () => {
  it("hydrates editable optional connector fields from safe config", () => {
    const form = buildOptionalConnectorEditForm(undefined, settings());

    assert.equal(form.url, "http://198.18.10.10:9000");
    assert.equal(form.identity, "akadmin");
    assert.equal(form.verifyTls, false);
    assert.equal(form.outpostUrl, "https://auth.example/outpost.goauthentik.io");
    assert.equal(form.expectEmbeddedOutpost, true);
  });

  it("never restores write-only secrets into the edit form", () => {
    const form = buildOptionalConnectorEditForm({ ...emptyOptionalConnectorForm, apiKey: "" }, settings());

    assert.equal(form.apiKey, "");
  });

  it("keeps an in-progress secret while merging refreshed safe config", () => {
    const form = mergeSafeConfigIntoOptionalForm({ ...emptyOptionalConnectorForm, apiKey: "pending-secret" }, settings());

    assert.equal(form.url, "http://198.18.10.10:9000");
    assert.equal(form.apiKey, "pending-secret");
  });
});
