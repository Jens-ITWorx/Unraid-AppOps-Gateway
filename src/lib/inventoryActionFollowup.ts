export type InventoryActionFollowUpTone = "success" | "warning" | "error";

export type InventoryActionFollowUpKind =
  | "baseline_update"
  | "bulk_ignore"
  | "bulk_import"
  | "discovery_run"
  | "drift_acknowledged"
  | "drift_incident"
  | "mapping_saved"
  | "review_metadata"
  | "single_ignore"
  | "single_import";

export interface InventoryActionFollowUpAction {
  label: string;
  href: string;
}

export interface InventoryActionFollowUp {
  tone: InventoryActionFollowUpTone;
  title: string;
  message: string;
  details: string[];
  actions: InventoryActionFollowUpAction[];
}

export interface InventoryActionFollowUpInput {
  kind: InventoryActionFollowUpKind;
  success: boolean;
  count?: number;
  appId?: string;
  containerName?: string;
  driftId?: string;
  incidentId?: string;
  message?: string;
}

const countLabel = (count?: number): string => `${count ?? 1} item(s)`;

const focusedHref = (path: string, query?: string): string => (
  query ? `${path}?query=${encodeURIComponent(query)}` : path
);

const failedFollowUp = (input: InventoryActionFollowUpInput): InventoryActionFollowUp => ({
  tone: "error",
  title: "Actie niet afgerond",
  message: input.message || "De Inventory actie is niet afgerond. Controleer de bronstatus en probeer opnieuw.",
  details: ["Er is geen externe container- of connectorwijziging uitgevoerd door AppOps."],
  actions: [
    { label: "Bekijk Inventory", href: "/inventory/discovery" },
    { label: "Zoek in Audit", href: "/audit?query=inventory" },
  ],
});

export const buildInventoryActionFollowUp = (input: InventoryActionFollowUpInput): InventoryActionFollowUp => {
  if (!input.success) {
    return failedFollowUp(input);
  }

  switch (input.kind) {
    case "bulk_import":
      return {
        tone: "success",
        title: "Bulk import afgerond",
        message: `${countLabel(input.count)} geimporteerd met AppOps safe defaults. AppOps apps en mappings zijn bijgewerkt; containers of externe services zijn niet gemuteerd.`,
        details: ["Controleer mappings en appdetail voordat je voice-write of connectoracties gebruikt."],
        actions: [
          { label: "Bekijk mappings", href: "/inventory/mapping" },
          { label: "Open Apps", href: "/apps" },
          { label: "Open Operations Map", href: "/operations-map" },
        ],
      };
    case "bulk_ignore":
      return {
        tone: "success",
        title: "Bulk ignore afgerond",
        message: `${countLabel(input.count)} genegeerd in het AppOps reviewledger. Dit verwijdert, stopt of wijzigt geen containers.`,
        details: ["Genegeerde discovery-items blijven traceerbaar via Inventory en Audit."],
        actions: [
          { label: "Bekijk discovery", href: "/inventory/discovery" },
          { label: "Open Operations Map", href: "/operations-map" },
          { label: "Zoek in Audit", href: "/audit?query=inventory" },
        ],
      };
    case "single_import":
      return {
        tone: "success",
        title: "Container geimporteerd",
        message: `${input.containerName || "Container"} is als AppOps metadata geimporteerd. De container zelf is niet aangepast.`,
        details: ["Controleer de app, mapping en connectorstatus voordat je vervolgacties uitvoert."],
        actions: [
          { label: "Open app", href: input.appId ? `/apps/${input.appId}` : "/apps" },
          { label: "Bekijk mappings", href: "/inventory/mapping" },
          { label: "Zoek in Audit", href: "/audit?query=inventory.import" },
        ],
      };
    case "single_ignore":
      return {
        tone: "success",
        title: "Discovery item genegeerd",
        message: `${input.containerName || "Discovery item"} is genegeerd in AppOps metadata. De runtime-container blijft ongemoeid.`,
        details: ["Gebruik Discovery opnieuw als je dit item later toch wil reviewen."],
        actions: [
          { label: "Bekijk discovery", href: "/inventory/discovery" },
          { label: "Zoek in Audit", href: "/audit?query=inventory.ignore" },
        ],
      };
    case "mapping_saved":
      return {
        tone: "success",
        title: "Mapping opgeslagen",
        message: `${input.containerName || "Container"} is aan een bestaande AppOps app gekoppeld. Voice-write acties blijven uit voor review; de container zelf is niet aangepast.`,
        details: ["Controleer de dependencykaart en appdetail om te zien of de relatie logisch staat."],
        actions: [
          { label: "Open app", href: input.appId ? `/apps/${input.appId}` : "/apps" },
          { label: "Bekijk mappings", href: "/inventory/mapping" },
          { label: "Open Operations Map", href: focusedHref("/operations-map", input.appId) },
          { label: "Zoek in Audit", href: "/audit?query=inventory.review.map_existing" },
        ],
      };
    case "drift_incident": {
      const focus = input.incidentId || input.driftId;
      return {
        tone: "warning",
        title: "Drift incident aangemaakt",
        message: "Drift is als AppOps incident geregistreerd. Dit muteert geen container of externe service.",
        details: ["Gebruik het incident als werkqueue; eventuele uitvoering blijft via policy, approval en handmatige operatorcontrole lopen."],
        actions: [
          { label: "Open incident", href: focusedHref("/incidents", focus) },
          { label: "Bekijk drift", href: "/inventory/drift" },
          { label: "Zoek in Audit", href: "/audit?query=inventory.drift.create_incident" },
        ],
      };
    }
    case "drift_acknowledged":
      return {
        tone: "success",
        title: "Drift acknowledged",
        message: "Drift is alleen in AppOps metadata acknowledged. Er is geen container- of connectorwijziging uitgevoerd.",
        details: ["Nieuwe drift met een ander fingerprint blijft opnieuw zichtbaar."],
        actions: [
          { label: "Bekijk drift", href: "/inventory/drift" },
          { label: "Zoek in Audit", href: "/audit?query=inventory.drift.acknowledge" },
        ],
      };
    case "review_metadata":
      return {
        tone: "success",
        title: "Review metadata opgeslagen",
        message: `${input.containerName || "Discovery item"} is bijgewerkt in het Inventory reviewledger. Runtime-state en externe services zijn niet gewijzigd.`,
        details: ["Gebruik import of mapping pas wanneer de reviewvelden kloppen."],
        actions: [
          { label: "Bekijk discovery", href: "/inventory/discovery" },
          { label: "Zoek in Audit", href: "/audit?query=inventory.review.update_metadata" },
        ],
      };
    case "baseline_update":
      return {
        tone: "success",
        title: "Baseline bijgewerkt",
        message: "De drift-baseline is bijgewerkt vanuit het huidige Inventory ledger. Dit is een AppOps referentiepunt, geen runtime-mutatie.",
        details: ["Controleer drift opnieuw om te zien welke verschillen nog relevant blijven."],
        actions: [
          { label: "Bekijk drift", href: "/inventory/drift" },
          { label: "Zoek in Audit", href: "/audit?query=inventory.baseline" },
        ],
      };
    case "discovery_run":
      return {
        tone: "success",
        title: "Discovery afgerond",
        message: `${countLabel(input.count)} gevonden via read-only discovery. Import, ignore en mapping blijven aparte operatoracties.`,
        details: ["Review nieuwe of gewijzigde items voordat ze onderdeel worden van de AppOps appcatalogus."],
        actions: [
          { label: "Bekijk discovery", href: "/inventory/discovery" },
          { label: "Import mappings", href: "/inventory/mapping" },
          { label: "Open Containers", href: "/containers" },
        ],
      };
    default:
      return {
        tone: "success",
        title: "Inventory actie afgerond",
        message: input.message || "De Inventory actie is afgerond.",
        details: ["Controleer de relevante Inventory-tab en Audit voor opvolging."],
        actions: [
          { label: "Bekijk Inventory", href: "/inventory/discovery" },
          { label: "Zoek in Audit", href: "/audit?query=inventory" },
        ],
      };
  }
};
