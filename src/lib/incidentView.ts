import type { Incident } from "../types/appops.ts";

export interface IncidentFilterOptions {
  query: string;
  status: string;
  severity: string;
}

export interface IncidentEmptyStateAction {
  label: string;
  href: string;
}

export interface IncidentEmptyState {
  title: string;
  message: string;
  actions: IncidentEmptyStateAction[];
}

export const filterIncidents = (
  incidents: Incident[],
  options: IncidentFilterOptions,
): Incident[] => {
  const query = options.query.trim().toLowerCase();

  return incidents.filter(incident => {
    if (options.status === "active" && incident.status === "resolved") return false;
    if (options.status !== "all" && options.status !== "active" && incident.status !== options.status) return false;
    if (options.severity !== "all" && incident.severity !== options.severity) return false;
    if (!query) return true;

    return [
      incident.id,
      incident.title,
      incident.severity,
      incident.status,
      incident.evidence.source,
      incident.evidence.check,
      incident.evidence.observed,
      incident.evidence.expected,
      ...incident.suggestedActions,
    ].some(value => value.toLowerCase().includes(query));
  });
};

export const buildIncidentEmptyState = (
  options: { totalIncidents: number; visibleIncidents: number; query: string; status: string; severity: string },
): IncidentEmptyState => {
  const query = options.query.trim();

  if (options.totalIncidents === 0) {
    return {
      title: "Geen actieve incidenten",
      message: "Er zijn geen incidenten geregistreerd. Gebruik Safety Center en Notifications om nieuwe signalen read-only te evalueren.",
      actions: [
        { label: "Open Safety Center", href: "/safety" },
        { label: "Open Notifications", href: "/notifications" },
      ],
    };
  }

  if (query || options.status !== "active" || options.severity !== "all") {
    return {
      title: "Geen incidenten voor deze filter",
      message: query
        ? `Er zijn geen incidenten gevonden voor "${query}". Controleer Safety, Audit of Notifications om hetzelfde signaal te volgen.`
        : "Er zijn incidenten aanwezig, maar niet voor deze status/severity-combinatie.",
      actions: [
        { label: "Toon alle incidenten", href: "/incidents" },
        { label: "Open Safety Center", href: "/safety" },
        ...(query ? [
          { label: "Zoek in Audit", href: `/audit?query=${encodeURIComponent(query)}` },
          { label: "Open Notifications", href: `/notifications?query=${encodeURIComponent(query)}` },
        ] : []),
      ],
    };
  }

  return {
    title: "Geen zichtbare incidenten",
    message: "De huidige selectie bevat geen zichtbare incidenten. Toon alles of open Safety Center voor de bredere posture.",
    actions: [
      { label: "Toon alle incidenten", href: "/incidents" },
      { label: "Open Safety Center", href: "/safety" },
    ],
  };
};
