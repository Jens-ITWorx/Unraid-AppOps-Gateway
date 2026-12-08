import type { DiscoveredContainer } from "@/types/appops";

export type ReviewWorkloadFilter = "all" | "actionable" | "protected" | "unknown" | "high_risk";

export type ReviewWorkloadOptions = {
  filter: ReviewWorkloadFilter;
  query: string;
};

export type ReviewWorkloadSummary = {
  total: number;
  actionable: number;
  protected: number;
  highRisk: number;
  unknown: number;
};

export type ReviewWorkloadView = {
  summary: ReviewWorkloadSummary;
  items: DiscoveredContainer[];
};

export type ReviewSelectionState = Record<string, boolean>;

export type ReviewSelectionSummary = {
  visibleActionableIds: string[];
  selectedVisibleActionable: number;
  selectedTotal: number;
  allVisibleActionableSelected: boolean;
  hasVisibleActionable: boolean;
};

const riskRank = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
} as const;

const actionableStates = new Set(["discovered", "unmapped", "changed", "missing"]);

const isActionable = (item: DiscoveredContainer): boolean => actionableStates.has(item.importStatus);
const isHighRisk = (item: DiscoveredContainer): boolean => item.suggestedCriticality === "critical" || item.suggestedCriticality === "high";
const isUnknown = (item: DiscoveredContainer): boolean => (
  item.suggestedAppType === "unknown" ||
  item.suggestedConnector === "none" ||
  item.importStatus === "unmapped" ||
  item.confidence < 0.5
);

const searchableText = (item: DiscoveredContainer): string => [
  item.displayName,
  item.name,
  item.image,
  item.suggestedAppType,
  item.suggestedCategory,
  item.suggestedConnector,
  item.importStatus,
].join(" ").toLowerCase();

const priorityScore = (item: DiscoveredContainer): number => {
  let score = 0;
  if (isActionable(item)) score += 1_000;
  score += (riskRank[item.suggestedCriticality] || 0) * 20;
  if (item.protected || item.privacySensitive) score += 50;
  if (isUnknown(item)) score += 45;
  if (item.importStatus === "changed") score += 20;
  return score;
};

const matchesFilter = (item: DiscoveredContainer, filter: ReviewWorkloadFilter): boolean => {
  if (filter === "actionable") return isActionable(item);
  if (filter === "protected") return Boolean(item.protected || item.privacySensitive);
  if (filter === "unknown") return isUnknown(item);
  if (filter === "high_risk") return isHighRisk(item);
  return true;
};

export const buildReviewWorkload = (
  containers: DiscoveredContainer[],
  options: ReviewWorkloadOptions,
): ReviewWorkloadView => {
  const query = options.query.trim().toLowerCase();
  const summary = containers.reduce<ReviewWorkloadSummary>((acc, item) => {
    acc.total += 1;
    if (isActionable(item)) acc.actionable += 1;
    if (item.protected || item.privacySensitive) acc.protected += 1;
    if (isHighRisk(item)) acc.highRisk += 1;
    if (isUnknown(item)) acc.unknown += 1;
    return acc;
  }, { total: 0, actionable: 0, protected: 0, highRisk: 0, unknown: 0 });

  const items = containers
    .filter((item) => matchesFilter(item, options.filter))
    .filter((item) => !query || searchableText(item).includes(query))
    .sort((left, right) => {
      const scoreDelta = priorityScore(right) - priorityScore(left);
      if (scoreDelta !== 0) return scoreDelta;
      return left.displayName.localeCompare(right.displayName);
    });

  return { summary, items };
};

export const buildReviewSelection = (
  items: DiscoveredContainer[],
  selected: ReviewSelectionState,
): ReviewSelectionSummary => {
  const visibleActionableIds = items.filter(isActionable).map((item) => item.id);
  const selectedVisibleActionable = visibleActionableIds.filter((id) => Boolean(selected[id])).length;

  return {
    visibleActionableIds,
    selectedVisibleActionable,
    selectedTotal: Object.values(selected).filter(Boolean).length,
    allVisibleActionableSelected: visibleActionableIds.length > 0 && selectedVisibleActionable === visibleActionableIds.length,
    hasVisibleActionable: visibleActionableIds.length > 0,
  };
};

export const setVisibleActionableSelection = (
  items: DiscoveredContainer[],
  selected: ReviewSelectionState,
  checked: boolean,
): ReviewSelectionState => {
  const next = { ...selected };
  for (const item of items) {
    if (!isActionable(item)) continue;
    if (checked) {
      next[item.id] = true;
    } else {
      delete next[item.id];
    }
  }
  return next;
};
