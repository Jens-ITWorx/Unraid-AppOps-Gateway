import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { Incident } from "../types/appops.ts";
import { buildIncidentEmptyState, filterIncidents } from "./incidentView.ts";

const incident = (overrides: Partial<Incident> = {}): Incident => ({
  id: "inc-1",
  severity: "high",
  status: "open",
  title: "NPM certificate warning",
  detectedTime: "2026-07-09T00:00:00Z",
  evidence: {
    source: "safety",
    check: "certificate_expiry",
    observed: "certificate expires in 5 days",
    expected: "certificate valid for 14+ days",
    timestamp: "2026-07-09T00:00:00Z",
  },
  suggestedActions: ["npm.expiring_certificates"],
  ...overrides,
});

describe("filterIncidents", () => {
  it("matches incidents by query, status, severity, evidence and suggested actions", () => {
    const rows = [
      incident(),
      incident({
        id: "inc-2",
        severity: "medium",
        status: "acknowledged",
        title: "Deluge queue stalled",
        evidence: {
          source: "media_pipeline",
          check: "download_stalled",
          observed: "3 stalled downloads",
          expected: "downloads progressing",
          timestamp: "2026-07-09T00:00:00Z",
        },
        suggestedActions: ["deluge.resume_all"],
      }),
    ];

    assert.deepEqual(filterIncidents(rows, { query: "certificate", status: "all", severity: "all" }).map(item => item.id), ["inc-1"]);
    assert.deepEqual(filterIncidents(rows, { query: "deluge.resume_all", status: "acknowledged", severity: "medium" }).map(item => item.id), ["inc-2"]);
    assert.deepEqual(filterIncidents(rows, { query: "", status: "active", severity: "all" }).map(item => item.id), ["inc-1", "inc-2"]);
  });
});

describe("buildIncidentEmptyState", () => {
  it("turns an unmatched focused incident query into safe investigation links", () => {
    const state = buildIncidentEmptyState({ totalIncidents: 3, visibleIncidents: 0, query: "npm", status: "open", severity: "all" });

    assert.equal(state.title, "Geen incidenten voor deze filter");
    assert.match(state.message, /npm/);
    assert.deepEqual(state.actions, [
      { label: "Toon alle incidenten", href: "/incidents" },
      { label: "Open Safety Center", href: "/safety" },
      { label: "Zoek in Audit", href: "/audit?query=npm" },
      { label: "Open Notifications", href: "/notifications?query=npm" },
    ]);
  });

  it("describes an empty incident list without fabricating incidents", () => {
    const state = buildIncidentEmptyState({ totalIncidents: 0, visibleIncidents: 0, query: "", status: "active", severity: "all" });

    assert.equal(state.title, "Geen actieve incidenten");
    assert.deepEqual(state.actions, [
      { label: "Open Safety Center", href: "/safety" },
      { label: "Open Notifications", href: "/notifications" },
    ]);
  });
});
