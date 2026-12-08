import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildHomeAssistantNotificationActionState, buildNotificationEmptyState, filterNotificationEvents } from "./homeAssistantNotificationState.ts";
import type { NotificationChannel, NotificationEvent } from "../types/appops.ts";

const channel = (overrides: Partial<NotificationChannel> = {}): NotificationChannel => ({
  id: "home_assistant",
  type: "home_assistant",
  name: "Home Assistant",
  enabled: false,
  config: {},
  safeConfig: { dryRun: false },
  secretRefs: ["HOME_ASSISTANT_TOKEN"],
  status: "disabled",
  hasSecret: true,
  missing: [],
  lastError: null,
  lastSentAt: null,
  lastTestAt: null,
  createdAt: "2026-07-09T00:00:00Z",
  updatedAt: "2026-07-09T00:00:00Z",
  ...overrides,
});

const event = (overrides: Partial<NotificationEvent> = {}): NotificationEvent => ({
  id: "notif-1",
  ruleId: "rule-1",
  source: "safety",
  eventType: "safety.finding",
  severity: "high",
  title: "Safety finding",
  message: "NPM certificate warning",
  category: "exposure",
  target: "nginx_proxy_manager",
  dedupeKey: "safety:npm",
  channels: ["dashboard", "home_assistant"],
  status: "failed",
  reason: "home assistant unreachable",
  payload: { findingId: "finding-1" },
  channelResults: { home_assistant: { status: "unreachable", reason: "timeout" } },
  read: false,
  createdAt: "2026-07-09T00:00:00Z",
  ...overrides,
});

describe("homeAssistantNotificationState", () => {
  it("blocks delivery tests while the saved channel is disabled", () => {
    const state = buildHomeAssistantNotificationActionState(channel(), { enabled: false, dryRun: false });

    assert.equal(state.deliveryReady, false);
    assert.match(state.sendDisabledReason || "", /disabled/i);
    assert.match(state.modeCopy, /verstuurt niets/i);
  });

  it("requires saving when the operator toggled enabled locally", () => {
    const state = buildHomeAssistantNotificationActionState(channel(), { enabled: true, dryRun: false });

    assert.equal(state.deliveryReady, false);
    assert.match(state.sendDisabledReason || "", /sla/i);
  });

  it("allows connected saved delivery and labels dry-run mode explicitly", () => {
    const state = buildHomeAssistantNotificationActionState(
      channel({ enabled: true, status: "connected", safeConfig: { dryRun: true } }),
      { enabled: true, dryRun: true },
    );

    assert.equal(state.deliveryReady, true);
    assert.equal(state.sendDisabledReason, null);
    assert.equal(state.sendLabel, "Dry-run test notification");
    assert.match(state.modeCopy, /geen externe notify-call/i);
  });
});

describe("filterNotificationEvents", () => {
  it("matches notification events by query, severity and status without inspecting secret values", () => {
    const rows = [
      event(),
      event({ id: "notif-2", source: "media_pipeline", severity: "medium", target: "deluge", status: "sent", channels: ["dashboard"], title: "Download stalled", channelResults: undefined }),
    ];

    assert.deepEqual(filterNotificationEvents(rows, { query: "home_assistant", severity: "all", status: "active" }).map(item => item.id), ["notif-1"]);
    assert.deepEqual(filterNotificationEvents(rows, { query: "deluge", severity: "medium", status: "sent" }).map(item => item.id), ["notif-2"]);
    assert.deepEqual(filterNotificationEvents(rows, { query: "", severity: "all", status: "active" }).map(item => item.id), ["notif-1", "notif-2"]);
  });
});

describe("buildNotificationEmptyState", () => {
  it("turns an unmatched notification query into safe follow-up links", () => {
    const state = buildNotificationEmptyState({ totalEvents: 5, visibleEvents: 0, query: "home_assistant", severity: "all", status: "failed" });

    assert.equal(state.title, "Geen notificaties voor deze filter");
    assert.match(state.message, /home_assistant/);
    assert.deepEqual(state.actions, [
      { label: "Toon alle notificaties", href: "/notifications" },
      { label: "Open setup", href: "/setup?step=voice" },
      { label: "Zoek in Audit", href: "/audit?query=home_assistant" },
    ]);
  });

  it("describes an empty notification inbox without fabricating events", () => {
    const state = buildNotificationEmptyState({ totalEvents: 0, visibleEvents: 0, query: "", severity: "all", status: "active" });

    assert.equal(state.title, "Geen notificaties");
    assert.deepEqual(state.actions, [
      { label: "Evaluate all", href: "/notifications" },
      { label: "Open Safety Center", href: "/safety" },
    ]);
  });
});
