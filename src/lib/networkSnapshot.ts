import type {
  AuthentikAuthCoverage,
  AuthentikOutpostHealth,
  AuthentikSecurityWarnings,
  ExposurePreferences,
  NetworkExposure,
  NpmAccessLists,
  NpmCertificates,
  NpmExposureSummary,
  NpmProxyHosts,
  NpmSecurityWarnings,
} from "@/types/appops";

export type NetworkSnapshotClient = {
  getExposurePreferences?: () => Promise<ExposurePreferences>;
  getNpmProxyHosts: () => Promise<NpmProxyHosts>;
  getNpmCertificates: () => Promise<NpmCertificates>;
  getNpmAccessLists: () => Promise<NpmAccessLists>;
  getNpmExposureSummary: () => Promise<NpmExposureSummary>;
  getNpmSecurityWarnings: () => Promise<NpmSecurityWarnings>;
  getAuthentikAuthCoverage: () => Promise<AuthentikAuthCoverage>;
  getAuthentikOutpostHealth: () => Promise<AuthentikOutpostHealth>;
  getAuthentikSecurityWarnings: () => Promise<AuthentikSecurityWarnings>;
  getNetworkExposure: () => Promise<NetworkExposure[]>;
};

export type NetworkSnapshotError = {
  source: string;
  message: string;
};

export type NetworkSnapshot = {
  preferences: ExposurePreferences;
  hosts: NpmProxyHosts | null;
  certificates: NpmCertificates | null;
  accessLists: NpmAccessLists | null;
  summary: NpmExposureSummary | null;
  warnings: NpmSecurityWarnings | null;
  authCoverage: AuthentikAuthCoverage | null;
  outpostHealth: AuthentikOutpostHealth | null;
  authWarnings: AuthentikSecurityWarnings | null;
  exposureRows: NetworkExposure[];
  partial: boolean;
  errors: NetworkSnapshotError[];
};

export type StartedNetworkSnapshotLoad = {
  exposureRows: NetworkExposure[];
  details: Promise<NetworkSnapshot>;
};

const messageFrom = (error: unknown) => (
  error instanceof Error ? error.message : "unknown error"
);

const settle = async <T,>(source: string, promise: Promise<T>) => {
  try {
    return { source, value: await promise, error: null as string | null };
  } catch (error) {
    return { source, value: null as T | null, error: messageFrom(error) };
  }
};

type SettledNetworkPart<T> = {
  source: string;
  value: T | null;
  error: string | null;
};

type NetworkSnapshotParts = {
  preferences: SettledNetworkPart<ExposurePreferences>;
  hosts: SettledNetworkPart<NpmProxyHosts>;
  certificates: SettledNetworkPart<NpmCertificates>;
  accessLists: SettledNetworkPart<NpmAccessLists>;
  summary: SettledNetworkPart<NpmExposureSummary>;
  warnings: SettledNetworkPart<NpmSecurityWarnings>;
  authCoverage: SettledNetworkPart<AuthentikAuthCoverage>;
  outpostHealth: SettledNetworkPart<AuthentikOutpostHealth>;
  authWarnings: SettledNetworkPart<AuthentikSecurityWarnings>;
  exposureRows: SettledNetworkPart<NetworkExposure[]>;
};

const buildSnapshot = (parts: NetworkSnapshotParts): NetworkSnapshot => {
  const allParts = Object.values(parts);
  const errors = allParts
    .filter((item) => item.error)
    .map((item) => ({ source: item.source, message: item.error || "unknown error" }));

  return {
    preferences: parts.preferences.value || { nginxAccessListChecksEnabled: true },
    hosts: parts.hosts.value,
    certificates: parts.certificates.value,
    accessLists: parts.accessLists.value,
    summary: parts.summary.value,
    warnings: parts.warnings.value,
    authCoverage: parts.authCoverage.value,
    outpostHealth: parts.outpostHealth.value,
    authWarnings: parts.authWarnings.value,
    exposureRows: parts.exposureRows.value || [],
    partial: errors.length > 0,
    errors,
  };
};

const startOptionalDetails = (client: NetworkSnapshotClient) => {
  const preferences = settle("exposurePreferences", client.getExposurePreferences
    ? client.getExposurePreferences()
    : Promise.resolve({ nginxAccessListChecksEnabled: true }));
  return Promise.all([
  settle("npmHosts", client.getNpmProxyHosts()),
  settle("certificates", client.getNpmCertificates()),
  settle("accessLists", preferences.then(part => part.value?.nginxAccessListChecksEnabled === false
    ? { success: true, status: "disabled", items: [], total: 0 }
    : client.getNpmAccessLists())),
  settle("summary", client.getNpmExposureSummary()),
  settle("npmWarnings", client.getNpmSecurityWarnings()),
  settle("authCoverage", client.getAuthentikAuthCoverage()),
  settle("outpostHealth", client.getAuthentikOutpostHealth()),
  settle("authWarnings", client.getAuthentikSecurityWarnings()),
  preferences,
] as const);
};

export const loadNetworkSnapshot = async (client: NetworkSnapshotClient): Promise<NetworkSnapshot> => {
  const [details, exposureRows] = await Promise.all([
    startOptionalDetails(client),
    settle("exposure", client.getNetworkExposure()),
  ]);
  const [hosts, certificates, accessLists, summary, warnings, authCoverage, outpostHealth, authWarnings, preferences] = details;
  return buildSnapshot({ hosts, certificates, accessLists, summary, warnings, authCoverage, outpostHealth, authWarnings, preferences, exposureRows });
};

export const startNetworkSnapshotLoad = async (client: NetworkSnapshotClient): Promise<StartedNetworkSnapshotLoad> => {
  const exposurePromise = client.getNetworkExposure();
  const optionalDetails = startOptionalDetails(client);
  const exposureRows = await exposurePromise;

  return {
    exposureRows,
    details: optionalDetails.then(([hosts, certificates, accessLists, summary, warnings, authCoverage, outpostHealth, authWarnings, preferences]) => (
      buildSnapshot({
        hosts,
        certificates,
        accessLists,
        summary,
        warnings,
        authCoverage,
        outpostHealth,
        authWarnings,
        preferences,
        exposureRows: { source: "exposure", value: exposureRows, error: null },
      })
    )),
  };
};
