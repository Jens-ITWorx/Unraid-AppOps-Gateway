import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildMediaPipelinePageLoadState, startMediaPipelinePageLoad } from "./mediaPipelinePageLoad.ts";
import type { MediaPipelineSummary } from "@/types/appops";

const summary = {
  success: true,
  status: "warning",
  message: "summary available",
  connectors: {},
  counts: {
    wantedSeries: 1,
    missingEpisodes: 0,
    activeDownloads: 0,
    stalledDownloads: 0,
    failedWidefrogJobs: 0,
    plexLibraries: 0,
    activeStreams: 0,
    transcodes: 0,
    indexers: 0,
    failingIndexers: 0,
  },
  risk: { level: "medium", reasons: [] },
  lastUpdated: "2026-07-09T19:00:00.000Z",
} satisfies MediaPipelineSummary;

const lastUpdated = "2026-07-09T19:00:00.000Z";

describe("buildMediaPipelinePageLoadState", () => {
  it("keeps the route usable when secondary media panels fail", () => {
    const state = buildMediaPipelinePageLoadState({
      summary: { status: "fulfilled", value: summary },
      flow: { status: "rejected", reason: new Error("signal is aborted without reason") },
      issues: { status: "fulfilled", value: { success: true, issues: [], lastUpdated } },
      downloads: { status: "rejected", reason: new Error("timeout") },
      library: { status: "rejected", reason: new Error("Backend 404") },
      activity: { status: "rejected", reason: new Error("timeout") },
      recommendations: { status: "fulfilled", value: { success: true, recommendations: [], lastUpdated } },
    });

    assert.equal(state.blockingError, false);
    assert.equal(state.summary, summary);
    assert.equal(state.flow, null);
    assert.deepEqual(state.issues, []);
    assert.match(state.warningMessage || "", /flow.*downloads.*library.*activity/i);
    assert.equal(state.errorMessage, null);
  });

  it("blocks the initial route only when the primary summary fails", () => {
    const state = buildMediaPipelinePageLoadState({
      summary: { status: "rejected", reason: new Error("summary timeout") },
      flow: { status: "fulfilled", value: { success: true, nodes: [], edges: [], lastUpdated } },
      issues: { status: "fulfilled", value: { success: true, issues: [], lastUpdated } },
      downloads: { status: "rejected", reason: new Error("timeout") },
      library: { status: "rejected", reason: new Error("timeout") },
      activity: { status: "rejected", reason: new Error("timeout") },
      recommendations: { status: "fulfilled", value: { success: true, recommendations: [], lastUpdated } },
    });

    assert.equal(state.blockingError, true);
    assert.equal(state.summary, null);
    assert.match(state.errorMessage || "", /summary timeout/i);
  });
});

describe("startMediaPipelinePageLoad", () => {
  it("returns the primary summary before slow secondary panels settle", async () => {
    let resolvedPrimary = false;
    const never = new Promise<never>(() => undefined);

    const load = startMediaPipelinePageLoad({
      getMediaPipelineSummary: async () => summary,
      getMediaPipelineFlow: () => never,
      getMediaPipelineIssues: () => never,
      getMediaPipelineDownloads: () => never,
      getMediaPipelineLibrary: () => never,
      getMediaPipelineActivity: () => never,
      getMediaPipelineRecommendations: () => never,
    });

    const timer = new Promise<"timeout">((resolve) => setTimeout(() => resolve("timeout"), 25));
    const result = await Promise.race([
      load.then((value) => {
        resolvedPrimary = true;
        return value.summary;
      }),
      timer,
    ]);

    assert.equal(resolvedPrimary, true);
    assert.equal(result, summary);
  });
});
