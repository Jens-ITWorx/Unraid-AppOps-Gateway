import type { NetworkExposure } from "@/types/appops";

export type ExposureFilter = "all" | "protected" | "high-risk";

export const readExposureFilter = (params: URLSearchParams): ExposureFilter => {
  const value = params.get("filter");
  return value === "protected" || value === "high-risk" ? value : "all";
};

export const withExposureFilter = (params: URLSearchParams, filter: ExposureFilter) => {
  const next = new URLSearchParams(params);
  if (filter === "all") next.delete("filter");
  else next.set("filter", filter);
  return next;
};

export const toggleExposureFilter = (current: ExposureFilter, selected: ExposureFilter): ExposureFilter => (
  current === selected ? "all" : selected
);

const highRisk = (row: NetworkExposure) => row.risk === "high" || row.risk === "critical";
const riskRank = { critical: 4, high: 3, medium: 2, low: 1 };

export const buildExposureView = (rows: NetworkExposure[], filter: ExposureFilter) => ({
  counts: {
    total: rows.length,
    protected: rows.filter(row => row.protected).length,
    highRisk: rows.filter(highRisk).length,
  },
  rows: rows.filter(row => filter === "all" || (filter === "protected" ? row.protected : highRisk(row)))
    .sort((left, right) => riskRank[right.risk] - riskRank[left.risk] || left.host.localeCompare(right.host)),
});
