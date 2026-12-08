import type { App, Status } from "@/types/appops";

export type AppReviewClosureState = "complete" | "needs_review" | "connector_missing" | "protected_review";

export type AppReviewClosureAction = {
  label: string;
  href: string;
  tone: "primary" | "secondary";
};

export type AppReviewClosureView = {
  state: AppReviewClosureState;
  status: Status;
  title: string;
  description: string;
  badges: string[];
  actions: AppReviewClosureAction[];
};

const actionableLifecycleStates = new Set(["discovered", "unmapped", "changed", "missing"]);
const noConnectorValues = new Set(["", "none", "unknown", "portainer"]);

const cleanText = (value?: string | null): string => (value || "").trim();

const appLifecycleState = (app: App): string => (
  cleanText(app.lifecycle_state) ||
  cleanText(app.discoveryStatus) ||
  cleanText(app.discovery?.lifecycleState) ||
  cleanText(app.discovery?.importStatus) ||
  "managed"
).toLowerCase();

const appConnectorId = (app: App): string => (
  cleanText(app.connector_type) ||
  cleanText(app.discovery?.connectorType) ||
  cleanText(app.discovery?.suggestedConnector) ||
  cleanText(app.id)
).toLowerCase();

const appConnectorStatus = (app: App): string => (
  cleanText(app.connector_status) ||
  cleanText(app.discovery?.connectorStatus) ||
  cleanText(app.connectorStatus)
).toLowerCase();

const isProtected = (app: App): boolean => Boolean(app.protected || app.is_protected || app.discovery?.protected || app.discovery?.isProtected);

const requiredSecrets = (app: App): string[] => (
  app.connector_required_secrets ||
  app.discovery?.connectorRequiredSecrets ||
  []
).filter(Boolean);

const confidenceBadge = (app: App): string | null => {
  const confidence = app.discovery_confidence ?? app.discovery?.confidence;
  if (typeof confidence !== "number") return null;
  return `confidence ${Math.round(confidence * 100)}%`;
};

const secretBadge = (count: number): string | null => {
  if (count < 1) return null;
  return count === 1 ? "1 secret" : `${count} secrets`;
};

export const buildAppReviewClosure = (app: App): AppReviewClosureView => {
  const lifecycleState = appLifecycleState(app);
  const connectorId = appConnectorId(app);
  const connectorStatus = appConnectorStatus(app);
  const secrets = requiredSecrets(app);
  const protectedApp = isProtected(app);
  const confidence = confidenceBadge(app);
  const missingConnectorConfig = connectorStatus === "missing_config" || secrets.length > 0;
  const needsReview = Boolean(app.needsReview) || actionableLifecycleStates.has(lifecycleState);
  const badges = [
    lifecycleState,
    protectedApp ? "protected" : null,
    confidence,
  ].filter(Boolean) as string[];

  if (protectedApp && needsReview) {
    return {
      state: "protected_review",
      status: "warning",
      title: "Protected app review nodig",
      description: "Deze app is beschermd en heeft operator review nodig voordat AppOps hem als stabiel beheerd ziet.",
      badges,
      actions: [{ label: "Open setup review", href: "/setup?step=review", tone: "primary" }],
    };
  }

  if (missingConnectorConfig && !noConnectorValues.has(connectorId)) {
    return {
      state: "connector_missing",
      status: "missing_config",
      title: "Connectorconfig ontbreekt",
      description: "Vul de connectorconfiguratie aan en test daarna de read-only status voordat je acties gebruikt.",
      badges: [
        connectorId,
        ...badges,
        secretBadge(secrets.length),
      ].filter(Boolean) as string[],
      actions: [{ label: "Configureer connector", href: `/setup?step=connectors&connector=${encodeURIComponent(connectorId)}`, tone: "primary" }],
    };
  }

  if (needsReview) {
    return {
      state: "needs_review",
      status: "warning",
      title: "Discovery review open",
      description: "Controleer type, criticality, connector en policy-profiel in de setup review voordat deze app volledig managed is.",
      badges,
      actions: [{ label: "Open setup review", href: "/setup?step=review", tone: "primary" }],
    };
  }

  return {
    state: "complete",
    status: "healthy",
    title: "Review afgerond",
    description: "Deze app is gekoppeld aan de inventory en heeft geen open setup-review actie.",
    badges: [lifecycleState, connectorStatus].filter(Boolean),
    actions: [],
  };
};
