import type { DeepHealth, RuntimeInfo, SecretStorageStatus } from "@/types/appops";

const unknownSecretStorage: SecretStorageStatus = {
  encryptedAtRest: false,
  enabled: false,
  keySource: "unknown",
  rotationEnabled: false,
  productionReady: false,
  status: "unknown",
  warnings: [],
};

export const getRuntimeSecretStorage = (runtime: RuntimeInfo | null): SecretStorageStatus =>
  runtime?.secretStorage || runtime?.secretStorageStatus || unknownSecretStorage;

export const buildSettingsRuntimeView = (runtime: RuntimeInfo | null, deepHealth: DeepHealth | null = null) => {
  const secretStorage = getRuntimeSecretStorage(runtime);
  const loading = !runtime;

  return {
    runtimeLabel: loading ? "Runtime laden..." : `${runtime.environment || "unknown"} - ${runtime.frontendMode || "unknown"}`,
    versionLabel: loading ? "Version laden..." : `Version ${runtime.version || "n/a"}`,
    dbStatusLabel: loading ? "Database laden..." : runtime.dbStatus || "unknown",
    dbPathLabel: runtime?.dbPath || "/data/appops.db",
    deepHealthStatusLabel: deepHealth?.status || (loading ? "Health laden..." : "unknown"),
    dataDirWritableLabel: deepHealth ? (deepHealth.checks.dataDirWritable ? "yes" : "no") : "unknown",
    secretEncryptedLabel: `encrypted: ${secretStorage.encryptedAtRest ? "enabled" : loading ? "unknown" : "warning"}`,
    secretKeySourceLabel: `key source: ${secretStorage.keySource || "unknown"}`,
    secretProductionLabel: `production: ${secretStorage.productionReady ? "ready" : loading ? "unknown" : "not ready"}`,
    secretRotationLabel: `rotation: ${secretStorage.rotationEnabled ? "enabled" : "manual"}`,
    secretWarnings: secretStorage.warnings || [],
  };
};
