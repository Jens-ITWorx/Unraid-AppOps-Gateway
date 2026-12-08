import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildSystemLoadChartData, formatLoadPercent, buildLoadSegments } from "./systemLoadChartView.ts";
import type { StatisticsSummary } from "../types/appops.ts";

const statistics = (cpu: Array<[string, number | null]>, ram: Array<[string, number | null]>): StatisticsSummary => ({
  generatedAt: cpu.at(-1)?.[0],
  sources: { unraid: "ok" },
  cpuHistory: cpu.map(([time, value]) => ({ time, value })),
  ramHistory: ram.map(([time, value]) => ({ time, value })),
  restartsByApp: [],
  blockedActions: 0,
  voiceActionCount: 0,
});

describe("buildSystemLoadChartData", () => {
  it("shows a single measured point without inventing five minutes of history", () => {
    const view = buildSystemLoadChartData(statistics(
      [["2026-07-10T00:00:00Z", 0]],
      [["2026-07-10T00:00:00Z", 38]],
    ));

    assert.equal(view.renderable, true);
    assert.equal(view.points.length, 1);
    assert.equal(view.points[0].cpu, 0);
    assert.equal(view.points[0].ram, 38);
    assert.match(view.caption, /eerste meting/i);
  });

  it("keeps multi-sample history unchanged except for labels", () => {
    const view = buildSystemLoadChartData(statistics(
      [["2026-07-10T00:00:00Z", 12], ["2026-07-10T00:05:00Z", 18]],
      [["2026-07-10T00:00:00Z", 40], ["2026-07-10T00:05:00Z", 44]],
    ));

    assert.equal(view.renderable, true);
    assert.deepEqual(view.points.map((point) => point.cpu), [12, 18]);
    assert.deepEqual(view.points.map((point) => point.ram), [40, 44]);
    assert.match(view.caption, /gemeten/i);
  });

  it("returns an explicit non-renderable state when no real samples exist", () => {
    const view = buildSystemLoadChartData(null);

    assert.equal(view.renderable, false);
    assert.deepEqual(view.points, []);
    assert.match(view.caption, /geen.*metingen/i);
  });

  it("keeps unavailable live metrics explicit instead of formatting them as zero", () => {
    const view = buildSystemLoadChartData(statistics(
      [["2026-07-10T00:00:00Z", null]],
      [["2026-07-10T00:00:00Z", 92]],
    ));

    assert.equal(view.renderable, true);
    assert.deepEqual(view.points.map((point) => point.cpu), [null]);
    assert.deepEqual(view.points.map((point) => point.ram), [92]);
    assert.equal(formatLoadPercent(view.currentCpu), "—");
    assert.equal(formatLoadPercent(view.currentRam), "92,0%");
  });

  it("aligns CPU, RAM and GPU by real timestamp without borrowing another sample", () => {
    const input = statistics(
      [["2026-07-10T00:00:00Z", 12.35], ["2026-07-10T00:00:30Z", 18.25]],
      [["2026-07-10T00:00:00Z", 40.55]],
    );
    input.gpuHistory = [{ time: "2026-07-10T00:00:10Z", value: 65.45 }];
    const view = buildSystemLoadChartData(input);
    assert.deepEqual(view.points.map(p => [p.cpu, p.ram, p.gpu]), [[12.35, 40.55, null], [null, null, 65.45], [18.25, null, null]]);
    assert.equal(view.points[2].timestamp - view.points[1].timestamp, 20_000);
    assert.equal(view.currentRam, null);
    assert.equal(view.currentGpu, null);
    assert.equal(formatLoadPercent(view.currentCpu), "18,3%");
  });

  it("sorts timestamps and rejects impossible values and invalid timestamps", () => {
    const view = buildSystemLoadChartData(statistics(
      [["2026-07-10T00:00:20Z", Infinity], ["invalid", 12], ["2026-07-10T00:00:00Z", 25.5]],
      [["2026-07-10T00:00:20Z", 101]],
    ));
    assert.equal(view.points.length, 2);
    assert.equal(view.points[0].cpu, 25.5);
    assert.equal(view.points[1].cpu, null);
    assert.equal(view.points[1].ram, null);
    assert.equal(formatLoadPercent(NaN), "—");
  });

  it("limits history to the selected real time window", () => {
    const view = buildSystemLoadChartData(statistics(
      [["2026-07-10T00:00:00Z", 25], ["2026-07-10T00:10:00Z", 35]], [],
    ), 5);
    assert.equal(view.points.length, 1);
    assert.equal(view.points[0].cpu, 35);
  });

  it("draws time-proportional segments and breaks at missing measurements and long pauses", () => {
    const view = buildSystemLoadChartData(statistics([
      ["2026-07-10T00:00:00Z", 25], ["2026-07-10T00:00:10Z", 35],
      ["2026-07-10T00:00:30Z", null], ["2026-07-10T00:01:40Z", 15],
    ], []));
    const segments = buildLoadSegments(view.points, "cpu");
    assert.equal(segments.length, 2);
    assert.deepEqual(segments[0], [{ x: 0, y: 75 }, { x: 10, y: 65 }]);
    assert.deepEqual(segments[1], [{ x: 100, y: 85 }]);
  });
});
