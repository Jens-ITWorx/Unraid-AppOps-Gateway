import type { StatisticsSummary } from "../types/appops.ts";

export const metricRefreshInterval = (visibility: string): number | false => visibility === "visible" ? 5_000 : false;

export interface SystemLoadChartPoint {
  time: string;
  timestamp: number;
  cpu: number | null;
  ram: number | null;
  gpu: number | null;
}

export interface SystemLoadChartView {
  points: SystemLoadChartPoint[];
  renderable: boolean;
  caption: string;
  currentCpu: number | null;
  currentRam: number | null;
  currentGpu: number | null;
}

export const validLoadPercent = (value: unknown): number | null => (
  typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 100 ? value : null
);

export const formatSampleTime = (timestamp: number): string => new Date(timestamp).toLocaleTimeString("nl-BE", {
  hour: "2-digit", minute: "2-digit", second: "2-digit",
});

export const buildSystemLoadChartData = (statistics: StatisticsSummary | null, windowMinutes = 15): SystemLoadChartView => {
  const samples = new Map<number, SystemLoadChartPoint>();
  const histories = { cpu: statistics?.cpuHistory, ram: statistics?.ramHistory, gpu: statistics?.gpuHistory };
  for (const key of ["cpu", "ram", "gpu"] as const) {
    for (const sample of histories[key] ?? []) {
      const timestamp = Date.parse(sample.time);
      if (!Number.isFinite(timestamp)) continue;
      const point = samples.get(timestamp) ?? { time: sample.time, timestamp, cpu: null, ram: null, gpu: null };
      point[key] = validLoadPercent(sample.value);
      samples.set(timestamp, point);
    }
  }
  const ordered = [...samples.values()].sort((a, b) => a.timestamp - b.timestamp);
  const lastTimestamp = Math.max(ordered.at(-1)?.timestamp ?? 0, Date.parse(statistics?.generatedAt ?? "") || 0);
  const minutes = Number.isFinite(windowMinutes) && windowMinutes > 0 ? windowMinutes : 15;
  const points = ordered.filter(point => point.timestamp >= lastTimestamp - minutes * 60_000);
  const current = points.at(-1);
  const renderable = points.some(point => point.cpu !== null || point.ram !== null || point.gpu !== null);
  return {
    points,
    renderable,
    caption: !renderable ? "Geen recente metingen beschikbaar." : points.length === 1
      ? "Eerste meting. De historie bouwt op bij volgende metingen."
      : `${points.length} gemeten punten · ontbrekende waarden blijven onderbroken.`,
    currentCpu: current?.cpu ?? null,
    currentRam: current?.ram ?? null,
    currentGpu: current?.gpu ?? null,
  };
};

export const formatLoadPercent = (value: number | null): string => (
  validLoadPercent(value) !== null ? `${value!.toLocaleString("nl-BE", { minimumFractionDigits: 1, maximumFractionDigits: 1 })}%` : "—"
);

export const chartTimePosition = (points: SystemLoadChartPoint[], timestamp: number): number => {
  const start = points[0]?.timestamp ?? timestamp;
  const end = points.at(-1)?.timestamp ?? timestamp;
  return start === end ? 50 : ((timestamp - start) / (end - start)) * 100;
};

export const buildLoadSegments = (points: SystemLoadChartPoint[], key: "cpu" | "ram" | "gpu"): Array<Array<{ x: number; y: number }>> => {
  const segments: Array<Array<{ x: number; y: number }>> = [];
  let segment: Array<{ x: number; y: number }> | null = null;
  let previousTimestamp = 0;
  for (const point of points) {
    const value = point[key];
    if (value === null) { segment = null; continue; }
    if (!segment || point.timestamp - previousTimestamp > 30_000) {
      segment = [];
      segments.push(segment);
    }
    segment.push({ x: chartTimePosition(points, point.timestamp), y: 100 - value });
    previousTimestamp = point.timestamp;
  }
  return segments;
};
