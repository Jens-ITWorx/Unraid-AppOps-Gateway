export interface OperationEdge {
  from: string;
  to: string;
}

export interface OperationMapData {
  nodes: string[];
  edges: OperationEdge[];
  generatedAt?: string;
  sources?: {
    apps?: OperationMapSource;
    connectors?: OperationMapSource;
    policies?: OperationMapSource;
    secrets?: OperationMapSource;
  };
}

export type OperationImpact = "high" | "medium" | "low";
export type OperationImpactFilter = "all" | OperationImpact;
export type OperationMapSourceStatus = "ok" | "metadata_only" | "partial" | "error" | string;

export interface OperationMapSource {
  status: OperationMapSourceStatus;
  count: number;
}

export interface OperationMapFilterOptions {
  query: string;
  impact: OperationImpactFilter;
}

export interface OperationMapEmptyState {
  title: string;
  message: string;
  actions: Array<{ label: string; href: string }>;
}

export interface OperationMapSourceSummary {
  title: string;
  message: string;
  stats: Array<{ label: string; value: string }>;
  actions: Array<{ label: string; href: string }>;
}

const highRiskTargets = new Set(["Authentik", "Home Assistant", "PostgreSQL", "Nginx Proxy Manager"]);

const formatGeneratedAt = (value?: string): string | null => {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  const parts = new Intl.DateTimeFormat("nl-BE", {
    day: "numeric",
    month: "numeric",
    year: "numeric",
    timeZone: "Europe/Brussels",
  }).formatToParts(date);
  const byType = Object.fromEntries(parts.map(part => [part.type, part.value]));
  return `${byType.day}-${byType.month}-${byType.year}`;
};

export const getOperationImpact = (edge: OperationEdge): OperationImpact => {
  if (highRiskTargets.has(edge.to)) return "high";
  if (highRiskTargets.has(edge.from)) return "medium";
  return "low";
};

export const filterOperationMap = (
  mapData: OperationMapData,
  options: OperationMapFilterOptions,
): OperationMapData => {
  const query = options.query.trim().toLowerCase();
  const edges = mapData.edges.filter(edge => {
    if (options.impact !== "all" && getOperationImpact(edge) !== options.impact) return false;
    if (!query) return true;
    return [edge.from, edge.to].some(value => value.toLowerCase().includes(query));
  });
  const connectedNodes = new Set(edges.flatMap(edge => [edge.from, edge.to]));
  const standaloneNodes = mapData.nodes.filter(node => {
    if (connectedNodes.has(node)) return true;
    return query && node.toLowerCase().includes(query) && options.impact === "all";
  });

  return {
    nodes: standaloneNodes,
    edges,
  };
};

export const buildOperationMapEmptyState = (
  options: { totalEdges: number; visibleEdges: number; query: string; impact: OperationImpactFilter },
): OperationMapEmptyState => {
  const query = options.query.trim();

  if (options.totalEdges === 0) {
    return {
      title: "Geen dependency edges beschikbaar",
      message: "De Operations Map heeft nog geen dependency-relaties geladen. Gebruik Inventory en Connectors om discovery-context op te bouwen.",
      actions: [
        { label: "Open Inventory", href: "/inventory" },
        { label: "Open Connectors", href: "/connectors" },
      ],
    };
  }

  if (query || options.impact !== "all") {
    return {
      title: "Geen afhankelijkheden voor deze filter",
      message: query
        ? `Er is geen dependency-relatie gevonden voor "${query}". Gebruik Apps, Audit of Safety voor dezelfde operatorcontext.`
        : "Er zijn dependency-relaties beschikbaar, maar niet voor deze impactfilter.",
      actions: [
        { label: "Toon volledige map", href: "/operations-map" },
        { label: "Open Apps", href: query ? `/apps?query=${encodeURIComponent(query)}` : "/apps" },
        ...(query ? [{ label: "Zoek in Audit", href: `/audit?query=${encodeURIComponent(query)}` }] : []),
        { label: "Open Safety Center", href: "/safety" },
      ],
    };
  }

  return {
    title: "Geen zichtbare afhankelijkheden",
    message: "De huidige selectie bevat geen dependency-relaties. Toon de volledige map of open Inventory voor discovery-context.",
    actions: [
      { label: "Toon volledige map", href: "/operations-map" },
      { label: "Open Inventory", href: "/inventory" },
    ],
  };
};

export const buildOperationMapSourceSummary = (mapData: OperationMapData): OperationMapSourceSummary => {
  const sources = mapData.sources;
  const generatedLabel = formatGeneratedAt(mapData.generatedAt);
  const hasSourceCounts = Boolean(sources?.apps && sources?.connectors && sources?.policies);
  const sourceStats = hasSourceCounts
    ? `${sources?.apps?.count ?? 0} apps / ${sources?.connectors?.count ?? 0} connectors / ${sources?.policies?.count ?? 0} policies`
    : "apps/connectors/policies";
  const secretCount = sources?.secrets?.count;
  const secretContext = typeof secretCount === "number"
    ? ` ${secretCount} secret refs worden alleen als metadata meegeteld.`
    : " Secret-referenties blijven metadata-only.";
  const generatedContext = generatedLabel ? ` Laatst opgebouwd: ${generatedLabel}.` : "";

  return {
    title: "Canonical dependencykaart",
    message: `Gebaseerd op canonical apps, connectors, policies en secret-referenties.${secretContext}${generatedContext} Discoveryhistoriek hoort in Inventory; actuele runtime-state hoort in Containers.`,
    stats: [
      { label: "Nodes", value: String(mapData.nodes.length) },
      { label: "Edges", value: String(mapData.edges.length) },
      { label: hasSourceCounts ? "Sources" : "Bron", value: sourceStats },
    ],
    actions: [
      { label: "Open Inventory", href: "/inventory" },
      { label: "Open Containers", href: "/containers" },
      { label: "Open Safety", href: "/safety" },
    ],
  };
};
