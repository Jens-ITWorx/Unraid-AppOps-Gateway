import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { RuntimeInfo } from "@/types/appops";
import { buildSettingsRuntimeView } from "./settingsRuntimeView.ts";

const runtime = (overrides: Partial<RuntimeInfo> = {}): RuntimeInfo => ({
  version: "0.1.0",
  environment: "production",
  dataDirConfigured: true,
  dataDir: "/data",
  dbPath: "/data/appops.db",
  dbStatus: "ok",
  frontendMode: "static",
  frontendAssetsAvailable: true,
  setupComplete: true,
  liveReady: true,
  firstRunCompleted: true,
  coverageComplete: false,
  missingOptionalSources: ["home_assistant"],
  canonicalPort: 1216,
  canonicalInstance: true,
  setupStatus: {} as RuntimeInfo["setupStatus"],
  connectorConfigSummary: {},
  productionWarnings: [],
  ...overrides,
});

describe("buildSettingsRuntimeView", () => {
  it("uses secretStorageStatus when secretStorage is absent", () => {
    const view = buildSettingsRuntimeView(runtime({
      secretStorageStatus: {
        encryptedAtRest: true,
        enabled: true,
        keySource: "env",
        rotationEnabled: false,
        productionReady: true,
        status: "ready",
        warnings: [],
      },
    }));

    assert.equal(view.runtimeLabel, "production - static");
    assert.equal(view.versionLabel, "Version 0.1.0");
    assert.equal(view.secretEncryptedLabel, "encrypted: enabled");
    assert.equal(view.secretProductionLabel, "production: ready");
  });

  it("does not show production not-ready while runtime is still loading", () => {
    const view = buildSettingsRuntimeView(null);

    assert.equal(view.runtimeLabel, "Runtime laden...");
    assert.equal(view.versionLabel, "Version laden...");
    assert.equal(view.secretProductionLabel, "production: unknown");
  });
});
