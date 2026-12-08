import type { App, DiscoveredContainer } from "../types/appops.ts";

const reviewStatuses = new Set(["discovered", "unmapped", "changed"]);

export const DEFAULT_APP_CATALOG_FILTER = "all";

export interface AppInventoryReviewSignal {
  total: number;
  actionable: number;
  unknown: number;
  changed: number;
  protected: number;
}

export const isInventoryOnlyApp = (app: App): boolean => String(app.id || "").startsWith("discovered-");

export const filterCanonicalAppsForCatalog = (apps: App[]): App[] => (
  apps.filter(app => !isInventoryOnlyApp(app))
);

const preferredCategories = ["Media", "Downloads", "Auth", "Database", "Network", "Infrastructure", "Monitoring", "AI", "Productivity", "Dev"];

export const buildAppCategoryFilters = (apps: App[]): string[] => {
  const available = new Map<string, string>();
  for (const app of apps) {
    const category = String(app.category || "").trim();
    if (!category || ["unknown", "generic"].includes(category.toLowerCase())) continue;
    available.set(category.toLowerCase(), category);
  }
  return [
    ...preferredCategories.filter(category => available.has(category.toLowerCase())),
    ...[...available.values()]
      .filter(category => !preferredCategories.some(preferred => preferred.toLowerCase() === category.toLowerCase()))
      .sort((left, right) => left.localeCompare(right)),
  ];
};

export const buildAppInventoryReviewSignal = (containers: DiscoveredContainer[]): AppInventoryReviewSignal => {
  const signal: AppInventoryReviewSignal = {
    total: containers.length,
    actionable: 0,
    unknown: 0,
    changed: 0,
    protected: 0,
  };

  for (const container of containers) {
    const status = String(container.importStatus || "").toLowerCase();
    const appType = String(container.appType || container.suggestedAppType || "").toLowerCase();
    if (!reviewStatuses.has(status)) continue;

    signal.actionable += 1;
    if (status === "changed") signal.changed += 1;
    if (appType === "unknown" || container.suggestedAppId === "unknown") signal.unknown += 1;
    if (container.protected || container.isProtected || container.privacySensitive) signal.protected += 1;
  }

  return signal;
};
