import type { ConnectorSettings, SetupConnectionTestResult } from "../types/appops.ts";

export type SetupConnectorFeedbackTone = "success" | "warning" | "error";

export interface SetupConnectorFeedback {
  tone: SetupConnectorFeedbackTone;
  title: string;
  description: string;
  requiredFields: string[];
}

const connectorLabel = (connectorId: string): string => (
  connectorId
    .replace("nginx_proxy_manager", "Nginx Proxy Manager")
    .replace(/_/g, " ")
    .replace(/\b\w/g, char => char.toUpperCase())
);

export const buildConnectorSaveFeedback = (
  connectorId: string,
  settings: Pick<ConnectorSettings, "hasSecret" | "missing">,
  submittedSecret: boolean,
): SetupConnectorFeedback => {
  const missing = settings.missing || [];

  if (missing.length > 0) {
    return {
      tone: "warning",
      title: `${connectorLabel(connectorId)} configuratie deels opgeslagen`,
      description: submittedSecret
        ? "De secret is write-only opgeslagen, maar er ontbreken nog velden. Vul de ontbrekende configuratie aan en test daarna opnieuw."
        : "De veilige configuratie is opgeslagen, maar de secret of een verplicht veld ontbreekt nog. Bestaande secrets worden nooit teruggestuurd.",
      requiredFields: missing,
    };
  }

  return {
    tone: "success",
    title: `${connectorLabel(connectorId)} configuratie opgeslagen`,
    description: settings.hasSecret || submittedSecret
      ? "Secret en veilige configuratie zijn opgeslagen. Test de connector om live bereikbaarheid te bevestigen."
      : "Veilige configuratie is opgeslagen. Er is geen nieuwe secret ingevoerd; een bestaande opgeslagen secret blijft behouden als die aanwezig is.",
    requiredFields: [],
  };
};

export const buildConnectorTestFeedback = (
  connectorId: string,
  result: SetupConnectionTestResult,
): SetupConnectorFeedback => {
  const requiredFields = result.requiredFields || [];
  const label = connectorLabel(connectorId);

  if (result.success || result.connected || result.status === "connected") {
    return {
      tone: "success",
      title: `${label} live verbonden`,
      description: "De opgeslagen configuratie is getest en de connector is bereikbaar. Secretwaarden blijven verborgen.",
      requiredFields,
    };
  }

  if (result.status === "missing_config") {
    return {
      tone: "warning",
      title: `${label} mist configuratie`,
      description: "Vul de ontbrekende velden aan. Als een secret al opgeslagen is, hoef je die niet opnieuw in te voeren tenzij je hem wilt vervangen.",
      requiredFields,
    };
  }

  if (result.status === "endpoint_error") {
    return {
      tone: "error",
      title: "Portainer endpoint niet gevonden",
      description: "De Portainer API key werkt, maar de opgegeven Environment/Endpoint ID bestaat niet of is niet toegankelijk voor deze key.",
      requiredFields: requiredFields.length ? requiredFields : ["PORTAINER_ENDPOINT_ID"],
    };
  }

  if (result.status === "url_error") {
    return {
      tone: "error",
      title: `${label} URL is geen API base URL`,
      description: "Gebruik de root/base URL van de applicatie. Gebruik geen app-, flow-, login- of outpost-pad.",
      requiredFields: requiredFields.length ? requiredFields : [`${connectorId.toUpperCase()}_URL`],
    };
  }

  if (result.status === "auth_failed") {
    return {
      tone: "error",
      title: `${label} token geweigerd`,
      description: "De service weigert de opgeslagen secret. Maak of kopieer de API-tokenwaarde opnieuw en sla die write-only op.",
      requiredFields,
    };
  }

  if (result.status === "url_mismatch") {
    return {
      tone: "error",
      title: `${label} lijkt naar de verkeerde app te wijzen`,
      description: result.message || "Controleer de URL en API key. Deze connector lijkt een endpoint van een andere applicatie te gebruiken.",
      requiredFields,
    };
  }

  if (result.status === "unreachable") {
    return {
      tone: "error",
      title: `${label} niet bereikbaar`,
      description: result.message || "Controleer URL, poort, TLS-instelling en of de service vanaf AppOps bereikbaar is.",
      requiredFields,
    };
  }

  return {
    tone: "error",
    title: `${label} test vraagt aandacht`,
    description: result.message || "De connector gaf geen succesvolle test terug. Controleer de opgeslagen configuratie en probeer opnieuw.",
    requiredFields,
  };
};
