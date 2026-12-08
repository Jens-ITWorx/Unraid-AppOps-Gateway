const routeWidthClasses = {
  overview: "max-w-[118rem]",
  dense: "max-w-[128rem]",
  wide: "max-w-[144rem]",
  standard: "max-w-[120rem]",
} as const;

const denseRoutePrefixes = [
  "/apps",
  "/containers",
  "/inventory",
  "/operations-map",
  "/network",
  "/media-pipeline",
  "/storage",
  "/audit",
  "/jobs",
];

const wideRoutePrefixes = [
  "/ai/security-reviewer",
  "/ai/remediation-planner",
  "/command-center",
  "/connectors",
  "/safety",
  "/setup",
  "/unraid",
  "/integrations",
];

export const getRouteContentWidthClass = (pathname: string): string => {
  if (pathname === "/") return routeWidthClasses.overview;
  if (denseRoutePrefixes.some((prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`))) {
    return routeWidthClasses.dense;
  }
  if (wideRoutePrefixes.some((prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`))) {
    return routeWidthClasses.wide;
  }

  return routeWidthClasses.standard;
};
