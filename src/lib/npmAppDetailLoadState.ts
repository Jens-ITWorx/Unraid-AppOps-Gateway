import type {
  NpmAccessLists,
  NpmCertificates,
  NpmExposureSummary,
  NpmHealth,
  NpmProxyHosts,
  NpmSecurityWarnings,
} from "../types/appops.ts";

type Settled<T> = PromiseSettledResult<T>;

export interface NpmAppDetailLoadInput {
  healthResult: Settled<NpmHealth>;
  hostsResult: Settled<NpmProxyHosts>;
  certificatesResult: Settled<NpmCertificates>;
  expiringResult: Settled<NpmCertificates>;
  accessListsResult: Settled<NpmAccessLists>;
  exposureResult: Settled<NpmExposureSummary>;
  warningsResult: Settled<NpmSecurityWarnings>;
}

export interface NpmAppDetailLoadState {
  health: NpmHealth | null;
  proxyHosts: NpmProxyHosts;
  certificates: NpmCertificates;
  expiring: NpmCertificates;
  accessLists: NpmAccessLists;
  exposure: NpmExposureSummary;
  warnings: NpmSecurityWarnings;
  warningMessage: string | null;
}

const isRejected = <T>(result: Settled<T>): result is PromiseRejectedResult => result.status === "rejected";

const emptyHosts = (): NpmProxyHosts => ({ success: true, status: "ok", message: "proxy_hosts_empty", total: 0, items: [] });
const emptyCertificates = (message: string): NpmCertificates => ({ success: true, status: "ok", message, total: 0, items: [] });
const emptyAccessLists = (): NpmAccessLists => ({ success: true, status: "ok", message: "access_lists_empty", total: 0, items: [] });
const emptyWarnings = (): NpmSecurityWarnings => ({ success: true, status: "ok", message: "warnings_empty", total: 0, items: [] });

const exposureFromHosts = (hosts: NpmProxyHosts, warnings: NpmSecurityWarnings): NpmExposureSummary => {
  const items = hosts.items || [];
  return {
    success: true,
    status: "ok",
    message: "exposure_derived_from_proxy_hosts",
    totalProxyHosts: items.length,
    enabledProxyHosts: items.filter((host) => host.enabled).length,
    publicHosts: items.filter((host) => host.enabled).length,
    hostsWithoutCertificate: items.filter((host) => !host.certificateId).length,
    hostsWithExpiredCertificate: 0,
    hostsWithExpiringCertificate: 0,
    hostsWithoutAccessList: items.filter((host) => !host.accessListId).length,
    hostsWithoutSslForce: items.filter((host) => !host.sslForced).length,
    hostsWithWebsocket: items.filter((host) => host.websocketSupport).length,
    warnings: warnings.items || [],
  };
};

export const buildNpmAppDetailLoadState = ({
  healthResult,
  hostsResult,
  certificatesResult,
  expiringResult,
  accessListsResult,
  exposureResult,
  warningsResult,
}: NpmAppDetailLoadInput): NpmAppDetailLoadState => {
  const hosts = hostsResult.status === "fulfilled" ? hostsResult.value : emptyHosts();
  const warnings = warningsResult.status === "fulfilled" ? warningsResult.value : emptyWarnings();
  const failures = [healthResult, hostsResult, certificatesResult, expiringResult, accessListsResult, exposureResult, warningsResult].filter(isRejected).length;

  return {
    health: healthResult.status === "fulfilled" ? healthResult.value : null,
    proxyHosts: hosts,
    certificates: certificatesResult.status === "fulfilled" ? certificatesResult.value : emptyCertificates("certificates_unavailable"),
    expiring: expiringResult.status === "fulfilled" ? expiringResult.value : emptyCertificates("expiring_certificates_unavailable"),
    accessLists: accessListsResult.status === "fulfilled" ? accessListsResult.value : emptyAccessLists(),
    exposure: exposureResult.status === "fulfilled" ? exposureResult.value : exposureFromHosts(hosts, warnings),
    warnings,
    warningMessage: failures > 0 ? "NPM AppDetail deels geladen. Een of meer optionele NPM-detailbronnen zijn tijdelijk niet beschikbaar." : null,
  };
};
