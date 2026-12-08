import type { DiscoveredContainer } from "@/types/appops";

export type InventoryReviewFilter = "all" | "actionable" | "connector_ready" | "unknown" | "protected" | "changed" | "closed";
export type InventoryRecommendedAction = "import_connector" | "review_protected" | "review_generic" | "monitor_closed";

export type InventoryReviewOptions = {
  filter: InventoryReviewFilter;
  query: string;
};

export type InventoryReviewItem = DiscoveredContainer & {
  actionable: boolean;
  unknown: boolean;
  connectorReady: boolean;
  recommendedAction: InventoryRecommendedAction;
};

export type InventoryReviewSummary = {
  total: number;
  actionable: number;
  unknown: number;
  protected: number;
  connectorReady: number;
  changed: number;
  selectedActionable: number;
};

export type InventoryReviewLane = {
  id: "review_now" | "connector_ready" | "unknown_generic" | "closed";
  label: string;
  count: number;
  filter: InventoryReviewFilter;
  description: string;
};

export type InventoryReviewQueue = {
  summary: InventoryReviewSummary;
  lanes: InventoryReviewLane[];
  items: InventoryReviewItem[];
  visibleActionableIds: string[];
  selectedVisibleActionable: number;
  selectedTotal: number;
  allVisibleActionableSelected: boolean;
};

export type InventoryEmptyState = {
  title: string;
  message: string;
  actions: Array<{ label: string; href: string }>;
};

const actionableStates = new Set(["discovered", "unmapped", "changed"]);
const closedStates = new Set(["managed", "ignored", "missing"]);
const riskRank = { critical: 4, high: 3, medium: 2, low: 1 } as const;

const isActionable = (item: DiscoveredContainer): boolean => actionableStates.has(item.importStatus);
const isUnknown = (item: DiscoveredContainer): boolean => (
  isActionable(item) &&
  (
    item.suggestedAppType === "unknown" ||
    item.suggestedConnector === "none" ||
    item.confidence < 0.5 ||
    item.importStatus === "unmapped"
  )
);
const isConnectorReady = (item: DiscoveredContainer): boolean => (
  isActionable(item) &&
  Boolean(item.suggestedConnector) &&
  item.suggestedConnector !== "none"
);
const isProtected = (item: DiscoveredContainer): boolean => Boolean(item.protected || item.isProtected || item.privacySensitive);

const recommendedAction = (item: DiscoveredContainer): InventoryRecommendedAction => {
  if (!isActionable(item)) return "monitor_closed";
  if (isProtected(item)) return "review_protected";
  if (isConnectorReady(item)) return "import_connector";
  return "review_generic";
};

const priorityScore = (item: InventoryReviewItem): number => {
  if (!item.actionable) return 0;
  let score = 1_000;
  score += (riskRank[item.suggestedCriticality] || 0) * 30;
  if (item.protected || item.isProtected || item.privacySensitive) score += 80;
  if (item.importStatus === "changed") score += 70;
  if (item.connectorReady) score += 45;
  if (item.unknown) score -= 10;
  return score;
};

const searchableText = (item: DiscoveredContainer): string => [
  item.name,
  item.displayName,
  item.image,
  item.suggestedAppId,
  item.suggestedAppType,
  item.suggestedCategory,
  item.suggestedConnector,
  item.suggestedPolicyProfile,
  item.importStatus,
].join(" ").toLowerCase();

const matchesFilter = (item: InventoryReviewItem, filter: InventoryReviewFilter): boolean => {
  if (filter === "actionable") return item.actionable;
  if (filter === "connector_ready") return item.connectorReady;
  if (filter === "unknown") return item.unknown;
  if (filter === "protected") return isProtected(item);
  if (filter === "changed") return item.importStatus === "changed";
  if (filter === "closed") return closedStates.has(item.importStatus);
  return true;
};

export const buildInventoryReviewQueue = (
  containers: DiscoveredContainer[],
  options: InventoryReviewOptions,
  selected: Record<string, boolean> = {},
): InventoryReviewQueue => {
  const query = options.query.trim().toLowerCase();
  const enriched: InventoryReviewItem[] = containers.map((item) => ({
    ...item,
    actionable: isActionable(item),
    unknown: isUnknown(item),
    connectorReady: isConnectorReady(item),
    recommendedAction: recommendedAction(item),
  }));

  const summary = enriched.reduce<InventoryReviewSummary>((acc, item) => {
    acc.total += 1;
    if (item.actionable) acc.actionable += 1;
    if (item.unknown) acc.unknown += 1;
    if (isProtected(item)) acc.protected += 1;
    if (item.connectorReady) acc.connectorReady += 1;
    if (item.importStatus === "changed") acc.changed += 1;
    if (item.actionable && selected[item.id]) acc.selectedActionable += 1;
    return acc;
  }, { total: 0, actionable: 0, unknown: 0, protected: 0, connectorReady: 0, changed: 0, selectedActionable: 0 });

  const items = enriched
    .filter((item) => matchesFilter(item, options.filter))
    .filter((item) => !query || searchableText(item).includes(query))
    .sort((left, right) => {
      const scoreDelta = priorityScore(right) - priorityScore(left);
      if (scoreDelta !== 0) return scoreDelta;
      return left.name.localeCompare(right.name);
    });

  const visibleActionableIds = items.filter((item) => item.actionable).map((item) => item.id);
  const selectedVisibleActionable = visibleActionableIds.filter((id) => Boolean(selected[id])).length;

  return {
    summary,
    lanes: [
      { id: "review_now", label: "Review now", count: summary.actionable, filter: "actionable", description: "Alles wat nog import, ignore of operatorbeoordeling nodig heeft." },
      { id: "connector_ready", label: "Connector ready", count: summary.connectorReady, filter: "connector_ready", description: "Bekende app-types met connectoradvies; veilig te importeren met defaults." },
      { id: "unknown_generic", label: "Generic/unknown", count: summary.unknown, filter: "unknown", description: "Lage confidence of geen connector; eerst naam/type/policy controleren." },
      { id: "closed", label: "Afgehandeld", count: summary.total - summary.actionable, filter: "closed", description: "Managed, ignored of historische missing-items die niet in bulkacties zitten." },
    ],
    items,
    visibleActionableIds,
    selectedVisibleActionable,
    selectedTotal: Object.values(selected).filter(Boolean).length,
    allVisibleActionableSelected: visibleActionableIds.length > 0 && selectedVisibleActionable === visibleActionableIds.length,
  };
};

export const setInventoryVisibleSelection = (
  items: InventoryReviewItem[],
  selected: Record<string, boolean>,
  checked: boolean,
): Record<string, boolean> => {
  const next = { ...selected };
  for (const item of items) {
    if (!item.actionable) continue;
    if (checked) {
      next[item.id] = true;
    } else {
      delete next[item.id];
    }
  }
  return next;
};

export const buildInventoryEmptyState = (
  options: { totalContainers: number; visibleContainers: number; query: string; filter: InventoryReviewFilter },
): InventoryEmptyState => {
  const query = options.query.trim();

  if (options.totalContainers === 0) {
    return {
      title: "Geen discovery-items beschikbaar",
      message: "Er zijn nog geen containers in de inventory reviewqueue. Draai discovery of controleer de Portainer setup.",
      actions: [
        { label: "Run Discovery", href: "/inventory" },
        { label: "Open Setup", href: "/setup" },
      ],
    };
  }

  if (query || options.filter !== "all") {
    return {
      title: "Geen inventory-items voor deze filter",
      message: query
        ? `Er is geen inventory-item gevonden voor "${query}". Gebruik Apps, Audit of Operations Map voor dezelfde operatorcontext.`
        : "Er zijn inventory-items beschikbaar, maar niet voor deze reviewfilter.",
      actions: [
        { label: "Toon volledige inventory", href: "/inventory" },
        { label: "Open Apps", href: query ? `/apps?query=${encodeURIComponent(query)}` : "/apps" },
        ...(query ? [{ label: "Zoek in Audit", href: `/audit?query=${encodeURIComponent(query)}` }] : []),
        { label: "Open Operations Map", href: query ? `/operations-map?query=${encodeURIComponent(query)}` : "/operations-map" },
      ],
    };
  }

  return {
    title: "Geen zichtbare inventory-items",
    message: "De huidige selectie bevat geen discovery-items. Toon de volledige inventory of draai discovery opnieuw.",
    actions: [
      { label: "Toon volledige inventory", href: "/inventory" },
      { label: "Run Discovery", href: "/inventory" },
    ],
  };
};
