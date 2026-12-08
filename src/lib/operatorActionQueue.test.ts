import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { Incident, NotificationSummary, SafetyDashboard, SetupStatus } from "@/types/appops";
import { buildOperatorActionQueue } from "./operatorActionQueue.ts";

const setupStatus = (overrides: Partial<SetupStatus>): SetupStatus => ({
  firstRunCompleted: true,
  setupComplete: true,
  liveReady: true,
  coverageComplete: true,
  securityCoveragePartial: false,
  requiredStepsComplete: true,
  optionalStepsComplete: true,
  reviewBlockers: 0,
  managedApps: 12,
  needsReview: 0,
  missingOptionalSources: [],
  steps: [],
  warnings: [],
  nextActions: [],
  blockers: [],
  summary: {
    containersDiscovered: 20,
    appsManaged: 12,
    appsNeedReview: 0,
    connectorsMissingConfig: 0,
  },
  ...overrides,
});

const safetyDashboard = (overrides: Partial<SafetyDashboard>): SafetyDashboard => ({
  summary: {
    status: "healthy",
    score: 95,
    generatedAt: "2026-07-08T12:00:00Z",
    dataCompleteness: { percentage: 100, connectedSources: [], missingSources: [] },
    coverageStatus: {},
    criticalCount: 0,
    highCount: 0,
    mediumCount: 0,
    warningCount: 0,
    recommendationCount: 0,
    connectedSources: [],
    missingSources: [],
    sections: [],
  },
  sections: [],
  findings: [],
  recommendations: [],
  scoreBreakdown: {
    baseScore: 100,
    finalScore: 95,
    penalties: [],
    missingCoverageImpact: "none",
    criticalEvidence: [],
    explanation: "ok",
    missingSources: [],
    dataCompleteness: { percentage: 100, connectedSources: [], missingSources: [] },
    coverageStatus: {},
  },
  coverageSources: [],
  generatedAt: "2026-07-08T12:00:00Z",
  cache: { hit: false, ttlSeconds: 300, expiresAt: "2026-07-08T12:05:00Z", source: "fresh", generationDurationMs: 10 },
  ...overrides,
});

const notifications = (overrides: Partial<NotificationSummary>): NotificationSummary => ({
  unreadCount: 0,
  activeRulesCount: 2,
  suppressedCount: 0,
  failedCount: 0,
  channels: [],
  ...overrides,
});

const incident = (overrides: Partial<Incident>): Incident => ({
  id: "inc-1",
  severity: "high",
  status: "open",
  title: "Container restart loop",
  detectedTime: "2026-07-08T12:00:00Z",
  evidence: {
    source: "Portainer",
    check: "restart_count",
    observed: "5 restarts",
    expected: "0 restarts",
    timestamp: "2026-07-08T12:00:00Z",
  },
  suggestedActions: ["container.restart"],
  ...overrides,
});

describe("buildOperatorActionQueue", () => {
  it("prioritizes required setup blockers before safety and notifications", () => {
    const queue = buildOperatorActionQueue({
      setup: setupStatus({
        setupComplete: false,
        liveReady: false,
        requiredStepsComplete: false,
        blockers: ["portainer_missing"],
        nextActions: [{ id: "connect_portainer", required: true }],
      }),
      safety: safetyDashboard({
        findings: [{
          id: "safety-1",
          title: "Public host without Authentik",
          description: "Host is public without identity coverage.",
          severity: "critical",
          category: "exposure",
          affectedResources: ["public.example.com"],
          evidence: [],
          suggestedActions: [{ label: "Open Exposure", actionType: "open_page", href: "/network", executable: false }],
          source: "Safety Center",
          status: "open",
        }],
      }),
      notifications: notifications({ unreadCount: 3 }),
      incidents: [incident({ id: "inc-2" })],
    });

    assert.equal(queue.items[0].source, "setup");
    assert.equal(queue.items[0].href, "/setup");
    assert.equal(queue.items[1].source, "safety");
    assert.equal(queue.summaryLabel, "4 acties");
  });

  it("keeps healthy systems actionable but calm", () => {
    const queue = buildOperatorActionQueue({
      setup: setupStatus({}),
      safety: safetyDashboard({}),
      notifications: notifications({}),
      incidents: [],
    });

    assert.equal(queue.status, "clear");
    assert.equal(queue.items.length, 1);
    assert.equal(queue.items[0].title, "Geen directe operatoractie");
    assert.equal(queue.items[0].href, "/safety");
  });
});
