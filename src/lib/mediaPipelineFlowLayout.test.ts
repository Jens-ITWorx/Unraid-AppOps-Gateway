import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { MediaPipelineEdge, MediaPipelineNode } from "../types/appops.ts";
import { buildMediaPipelineFlowLayout } from "./mediaPipelineFlowLayout.ts";

const node = (id: string, type = "unknown"): MediaPipelineNode => ({
  id, label: id, type, status: "healthy", metrics: {}, actions: [],
});
const edge = (from: string, to: string): MediaPipelineEdge => ({
  from, to, status: "healthy", label: "relatie",
});

describe("media pipeline flow layout", () => {
  it("keeps the download and Widefrog chains independent without adding connections", () => {
    const layout = buildMediaPipelineFlowLayout([
      node("sonarr", "wanted"), node("prowlarr", "indexers"), node("deluge", "downloads"),
      node("widefrog", "processing"), node("plex", "library"), node("tautulli", "analytics"),
    ], [edge("sonarr", "prowlarr"), edge("prowlarr", "deluge"), edge("widefrog", "plex"), edge("plex", "tautulli")]);

    assert.equal(layout.lanes.length, 2);
    assert.deepEqual(layout.lanes.map(lane => lane.nodeIds), [
      ["sonarr", "prowlarr", "deluge"], ["widefrog", "plex", "tautulli"],
    ]);
    assert.deepEqual(layout.edges.map(item => [item.edge.from, item.edge.to]), [
      ["sonarr", "prowlarr"], ["prowlarr", "deluge"], ["widefrog", "plex"], ["plex", "tautulli"],
    ]);
    assert.ok(layout.nodes.find(item => item.node.id === "widefrog")!.y > layout.nodes.find(item => item.node.id === "deluge")!.y);
  });

  it("lays out dynamic Radarr branching and merging in the direction of the supplied edges", () => {
    const layout = buildMediaPipelineFlowLayout([
      node("sonarr", "wanted"), node("radarr", "wanted"), node("prowlarr", "indexers"),
      node("deluge", "downloads"), node("new-downloader", "downloads"),
    ], [edge("sonarr", "prowlarr"), edge("radarr", "prowlarr"), edge("prowlarr", "deluge"), edge("prowlarr", "new-downloader")]);
    const byId = new Map(layout.nodes.map(item => [item.node.id, item]));

    assert.equal(layout.lanes.length, 1);
    assert.ok(byId.get("sonarr")!.x < byId.get("prowlarr")!.x);
    assert.ok(byId.get("radarr")!.x < byId.get("prowlarr")!.x);
    assert.ok(byId.get("prowlarr")!.x < byId.get("new-downloader")!.x);
    assert.notEqual(byId.get("sonarr")!.y, byId.get("radarr")!.y);
    assert.notEqual(byId.get("deluge")!.y, byId.get("new-downloader")!.y);
    for (const first of layout.nodes) {
      for (const second of layout.nodes) {
        if (first === second) continue;
        assert.ok(first.x + layout.nodeWidth <= second.x || second.x + layout.nodeWidth <= first.x || first.y + layout.nodeHeight <= second.y || second.y + layout.nodeHeight <= first.y);
      }
    }
  });

  it("places unknown and isolated connector IDs without assuming a fixed six-node pipeline", () => {
    const layout = buildMediaPipelineFlowLayout([
      node("custom-source"), node("custom-target"), node("standalone"),
    ], [edge("custom-source", "custom-target")]);

    assert.equal(layout.nodes.length, 3);
    assert.equal(layout.lanes.length, 2);
    assert.ok(layout.nodes.every(item => Number.isFinite(item.x) && Number.isFinite(item.y)));
    assert.ok(layout.nodes.every(item => item.x >= 0 && item.y >= 0 && item.x + layout.nodeWidth <= layout.width && item.y + layout.nodeHeight <= layout.height));
  });

  it("retains dangling edges for a text explanation without drawing invented nodes", () => {
    const missingEdge = edge("present", "missing");
    const layout = buildMediaPipelineFlowLayout([node("present")], [missingEdge, edge("absent", "present")]);

    assert.equal(layout.nodes.length, 1);
    assert.equal(layout.edges.length, 0);
    assert.deepEqual(layout.unresolvedEdges, [missingEdge, edge("absent", "present")]);
  });

  it("handles cycles and self-references without dropping connectors or producing invalid geometry", () => {
    const layout = buildMediaPipelineFlowLayout([node("a"), node("b"), node("c")], [
      edge("a", "b"), edge("b", "a"), edge("b", "c"), edge("c", "c"),
    ]);
    const byId = new Map(layout.nodes.map(item => [item.node.id, item]));

    assert.equal(layout.nodes.length, 3);
    assert.equal(layout.edges.length, 4);
    assert.notEqual(byId.get("a")!.y, byId.get("b")!.y);
    assert.ok(byId.get("c")!.x > byId.get("b")!.x);
    assert.ok(layout.edges.every(item => !/NaN|Infinity|undefined/.test(item.path)));
    assert.ok(layout.edges.every(item => Number.isFinite(item.labelX) && Number.isFinite(item.labelY)));
  });

  it("routes a connection that skips a stage around the intermediate node", () => {
    const layout = buildMediaPipelineFlowLayout([node("a"), node("b"), node("c")], [edge("a", "b"), edge("b", "c"), edge("a", "c")]);
    const skip = layout.edges.find(item => item.edge.from === "a" && item.edge.to === "c")!;
    const middle = layout.nodes.find(item => item.node.id === "b")!;

    assert.ok(skip.labelY < middle.y);
    assert.equal(layout.edges.length, 3);
  });

  it("keeps return-edge labels within the scrollable canvas", () => {
    const layout = buildMediaPipelineFlowLayout([node("a"), node("b")], [edge("a", "b"), edge("b", "b")]);

    assert.ok(layout.edges.every(item => item.labelX - 65 >= 0 && item.labelX + 65 <= layout.width));
  });
});
