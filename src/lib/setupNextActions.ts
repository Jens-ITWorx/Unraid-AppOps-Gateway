import type { SetupStatus } from "@/types/appops";

export type SetupNextActionView = {
  id: string;
  label: string;
  description: string;
  targetStep: string;
  required: boolean;
  tone: "required" | "optional";
  connectorId?: string;
};

const connectorLabels: Record<string, string> = {
  authentik: "Authentik",
  deluge: "Deluge",
  home_assistant: "Home Assistant",
  nginx_proxy_manager: "Nginx Proxy Manager",
  plex: "Plex",
  prowlarr: "Prowlarr",
  radarr: "Radarr",
  sonarr: "Sonarr",
  tautulli: "Tautulli",
  unraid: "Unraid",
  widefrog: "Widefrog",
};

const displayConnector = (connectorId: string) => (
  connectorLabels[connectorId] || connectorId
    .split("_")
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ")
);

const optionalConnectorAction = (id: string, connectorId: string, required: boolean): SetupNextActionView => {
  const label = displayConnector(connectorId);

  return {
    id,
    label: `Configureer ${label}`,
    description: `Optionele ${label} coverage aanvullen. Dit blokkeert live-ready niet.`,
    targetStep: "connectors",
    required,
    tone: required ? "required" : "optional",
    connectorId,
  };
};

export const buildSetupNextActions = (status: SetupStatus | null | undefined): SetupNextActionView[] => {
  if (!status) return [];

  const sourceActions = status.nextActions.length
    ? status.nextActions
    : status.missingOptionalSources.map((connectorId) => ({
        id: `configure_optional_${connectorId}`,
        required: false,
      }));

  return sourceActions.map((action) => {
    const optionalPrefix = "configure_optional_";
    if (action.id.startsWith(optionalPrefix)) {
      return optionalConnectorAction(
        action.id,
        action.id.slice(optionalPrefix.length),
        action.required,
      );
    }

    if (action.id === "reconcile_setup_state") {
      return {
        id: action.id,
        label: "Reconcile setup state",
        description: "Reconstrueer first-run state uit bestaande live data zonder containers of secrets te wijzigen.",
        targetStep: "complete",
        required: action.required,
        tone: "required",
      };
    }

    return {
      id: action.id,
      label: action.id.replace(/_/g, " "),
      description: action.required ? "Required setup actie." : "Optionele setup actie.",
      targetStep: "complete",
      required: action.required,
      tone: action.required ? "required" : "optional",
    };
  });
};
