import type { ActionCapability, ActionRegistryItem, PolicyDecision, RiskLevel } from "@/types/appops";

export type ActionRegistryFilters = {
  query?: string;
  category?: string;
  risk?: RiskLevel | "all";
  policyDecision?: PolicyDecision | "all";
  capability?: ActionCapability | "all";
};

export type ActionRegistryFacets = {
  categories: string[];
  risk: Record<RiskLevel, number>;
  policy: Record<PolicyDecision, number>;
  capability: Record<ActionCapability, number>;
};

export type ActionRegistryView = {
  items: ActionRegistryItem[];
  facets: ActionRegistryFacets;
  activeFilterCount: number;
};

export type ActionRegistryPage = {
  items: ActionRegistryItem[];
  page: number;
  pageCount: number;
  pageSize: number;
  total: number;
  start: number;
  end: number;
};

export type ActionRegistryPreset = "blocked_destructive" | "approval_needed" | "safe_read_only";

export type ActionRegistryPresetView = {
  preset: ActionRegistryPreset;
  label: string;
  description: string;
  count: number;
  filters: ActionRegistryFilters;
};

const riskRank: Record<RiskLevel, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const policyRank: Record<PolicyDecision, number> = {
  blocked: 3,
  approval_required: 2,
  allowed: 1,
};

const emptyFacets = (): ActionRegistryFacets => ({
  categories: [],
  risk: { low: 0, medium: 0, high: 0, critical: 0 },
  policy: { allowed: 0, approval_required: 0, blocked: 0 },
  capability: { read_only: 0, operator: 0, destructive: 0 },
});

const matchesQuery = (item: ActionRegistryItem, query: string): boolean => {
  const normalized = query.trim().toLowerCase();
  if (!normalized) return true;
  return [
    item.id,
    item.label,
    item.category,
    item.target,
    item.risk,
    item.capability,
    item.policyDecision,
    item.policyReason,
  ].some((value) => value.toLowerCase().includes(normalized));
};

const sortRegistryItems = (items: ActionRegistryItem[]): ActionRegistryItem[] => (
  [...items].sort((left, right) => {
    const riskDelta = riskRank[right.risk] - riskRank[left.risk];
    if (riskDelta) return riskDelta;

    const policyDelta = policyRank[right.policyDecision] - policyRank[left.policyDecision];
    if (policyDelta) return policyDelta;

    return left.id.localeCompare(right.id);
  })
);

export const buildActionRegistryView = (
  items: ActionRegistryItem[],
  filters: ActionRegistryFilters,
): ActionRegistryView => {
  const facets = emptyFacets();
  const categories = new Set<string>();

  for (const item of items) {
    categories.add(item.category);
    facets.risk[item.risk] += 1;
    facets.policy[item.policyDecision] += 1;
    facets.capability[item.capability] += 1;
  }

  facets.categories = [...categories].sort((left, right) => left.localeCompare(right));

  const category = filters.category && filters.category !== "all" ? filters.category : "";
  const risk = filters.risk && filters.risk !== "all" ? filters.risk : "";
  const policyDecision = filters.policyDecision && filters.policyDecision !== "all" ? filters.policyDecision : "";
  const capability = filters.capability && filters.capability !== "all" ? filters.capability : "";
  const query = filters.query?.trim() || "";

  const activeFilterCount = [query, category, risk, policyDecision, capability].filter(Boolean).length;

  const filtered = items.filter((item) => (
    matchesQuery(item, query) &&
    (!category || item.category === category) &&
    (!risk || item.risk === risk) &&
    (!policyDecision || item.policyDecision === policyDecision) &&
    (!capability || item.capability === capability)
  ));

  return {
    items: sortRegistryItems(filtered),
    facets,
    activeFilterCount,
  };
};

export const paginateActionRegistryItems = (
  items: ActionRegistryItem[],
  requestedPage: number,
  requestedPageSize = 30,
): ActionRegistryPage => {
  const pageSize = Math.max(1, Math.floor(requestedPageSize));
  const pageCount = Math.max(1, Math.ceil(items.length / pageSize));
  const page = Math.min(pageCount, Math.max(1, Math.floor(requestedPage) || 1));
  const startIndex = (page - 1) * pageSize;
  const pageItems = items.slice(startIndex, startIndex + pageSize);

  return {
    items: pageItems,
    page,
    pageCount,
    pageSize,
    total: items.length,
    start: items.length ? startIndex + 1 : 0,
    end: startIndex + pageItems.length,
  };
};

export const getActionRegistryPresetFilters = (preset: ActionRegistryPreset): ActionRegistryFilters => {
  if (preset === "blocked_destructive") {
    return {
      policyDecision: "blocked",
      capability: "destructive",
    };
  }

  if (preset === "approval_needed") {
    return {
      policyDecision: "approval_required",
    };
  }

  return {
    policyDecision: "allowed",
    capability: "read_only",
  };
};

const presetLabels: Record<ActionRegistryPreset, { label: string; description: string }> = {
  blocked_destructive: {
    label: "Blocked destructive",
    description: "Toont gevaarlijke acties die bewust geblokkeerd blijven.",
  },
  approval_needed: {
    label: "Approval nodig",
    description: "Toont acties die eerst een expliciete approval-flow nodig hebben.",
  },
  safe_read_only: {
    label: "Safe read-only",
    description: "Toont veilige read-only checks die zonder mutatie gebruikt kunnen worden.",
  },
};

export const buildActionRegistryPresetView = (
  preset: ActionRegistryPreset,
  items: ActionRegistryItem[],
): ActionRegistryPresetView => {
  const filters = getActionRegistryPresetFilters(preset);
  const view = buildActionRegistryView(items, filters);
  const metadata = presetLabels[preset];

  return {
    preset,
    label: metadata.label,
    description: metadata.description,
    count: view.items.length,
    filters,
  };
};
