import type { App } from "../types/appops.ts";

export type AppFocusFilter =
  | "all"
  | "attention"
  | "healthy_connected"
  | "needs_review"
  | "unknown"
  | "missing_config"
  | "no_connector"
  | "unhealthy";

export interface AppFocusSummary {
  total: number;
  attention: number;
  healthyConnected: number;
  needsReview: number;
  unknown: number;
  missingConfig: number;
  noConnector: number;
  unhealthy: number;
}

const appConnectorStatus = (app: App): string => String(app.connectorStatus || app.connector_status || "").toLowerCase();
const appConnectorType = (app: App): string => String(app.connector_type || "").toLowerCase();

export const isUnknownApp = (app: App): boolean => (
  String(app.category || "").toLowerCase() === "unknown"
  || String(app.app_type || "").toLowerCase() === "unknown"
  || String(app.policy_profile || "").toLowerCase() === "generic_unknown"
  || app.suggestedAppId === "unknown"
);

export const appNeedsOperatorAttention = (app: App): boolean => (
  app.status === "unhealthy"
  || app.status === "critical"
  || app.needsReview === true
  || appConnectorStatus(app) === "missing_config"
  || isUnknownApp(app)
);

const hasNoConnector = (app: App): boolean => {
  const status = appConnectorStatus(app);
  const connectorType = appConnectorType(app);
  return status === "disconnected" || !connectorType || connectorType === "none";
};

export const buildAppFocusSummary = (apps: App[]): AppFocusSummary => {
  const summary: AppFocusSummary = {
    total: apps.length,
    attention: 0,
    healthyConnected: 0,
    needsReview: 0,
    unknown: 0,
    missingConfig: 0,
    noConnector: 0,
    unhealthy: 0,
  };

  for (const app of apps) {
    if (appNeedsOperatorAttention(app)) summary.attention += 1;
    if (app.status === "unhealthy" || app.status === "critical") summary.unhealthy += 1;
    if (app.needsReview) summary.needsReview += 1;
    if (isUnknownApp(app)) summary.unknown += 1;
    if (appConnectorStatus(app) === "missing_config") summary.missingConfig += 1;
    if (hasNoConnector(app)) summary.noConnector += 1;
    if (app.status === "healthy" && appConnectorStatus(app) === "connected" && !isUnknownApp(app) && !app.needsReview) {
      summary.healthyConnected += 1;
    }
  }

  return summary;
};

export const filterAppsByFocus = (apps: App[], focus: AppFocusFilter): App[] => {
  if (focus === "all") return apps;
  if (focus === "attention") return apps.filter(appNeedsOperatorAttention);
  if (focus === "healthy_connected") {
    return apps.filter(app => app.status === "healthy" && appConnectorStatus(app) === "connected" && !isUnknownApp(app) && !app.needsReview);
  }
  if (focus === "needs_review") return apps.filter(app => app.needsReview === true);
  if (focus === "unknown") return apps.filter(isUnknownApp);
  if (focus === "missing_config") return apps.filter(app => appConnectorStatus(app) === "missing_config");
  if (focus === "no_connector") return apps.filter(hasNoConnector);
  if (focus === "unhealthy") return apps.filter(app => app.status === "unhealthy" || app.status === "critical");
  return apps;
};
