import { flattenNavigationGroups } from "./navigationGroups";

const explicitRouteTitles: Record<string, string> = {
  "/setup": "Setup",
  "/inventory/discovery": "Inventory Discovery",
  "/inventory/mapping": "Inventory Mapping",
  "/inventory/drift": "Inventory Drift",
  "/ai/recommendations": "AI Recommendations",
  "/ai/chat": "AI Chat",
  "/ai/tools": "AI Tools",
};

const navigationRouteTitles = new Map(
  flattenNavigationGroups().map((item) => [item.path, item.label]),
);

const normalizePathname = (pathname: string): string => {
  const normalized = pathname.trim().replace(/\/+$/, "");
  return normalized || "/";
};

export const getRouteTitle = (pathname: string): string => {
  const normalized = normalizePathname(pathname);
  if (/^\/apps\/[^/]+$/.test(normalized)) return "Applicatiedetail";

  const explicit = explicitRouteTitles[normalized];
  if (explicit) return explicit;

  return navigationRouteTitles.get(normalized) ?? "Pagina niet gevonden";
};

export const getRouteDocumentTitle = (pathname: string): string =>
  `${getRouteTitle(pathname)} · Unraid AppOps Gateway`;
