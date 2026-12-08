import assert from "node:assert/strict";
import { describe, it } from "node:test";

import type { Playbook } from "../types/appops.ts";
import { buildPlaybookEmptyState, filterPlaybooks } from "./playbookView.ts";

const playbook = (overrides: Partial<Playbook> = {}): Playbook => ({
  id: "pb-1",
  name: "Restart unhealthy container",
  description: "Policy-gated restart with audit checks.",
  risk: "medium",
  allowedSources: ["manual", "automation"],
  requiredConnectors: ["portainer"],
  steps: ["Review health", "Request approval", "Restart container"],
  successRate: 92,
  ...overrides,
});

describe("filterPlaybooks", () => {
  it("matches playbooks by query, risk and source", () => {
    const rows = [
      playbook(),
      playbook({
        id: "pb-2",
        name: "Review media downloads",
        description: "Inspect stalled Deluge downloads.",
        risk: "low",
        allowedSources: ["manual"],
        requiredConnectors: ["deluge"],
        steps: ["Open media pipeline", "Review stalled downloads"],
      }),
    ];

    assert.deepEqual(filterPlaybooks(rows, { query: "portainer", risk: "all", source: "all" }).map(item => item.id), ["pb-1"]);
    assert.deepEqual(filterPlaybooks(rows, { query: "stalled", risk: "low", source: "manual" }).map(item => item.id), ["pb-2"]);
    assert.deepEqual(filterPlaybooks(rows, { query: "", risk: "all", source: "automation" }).map(item => item.id), ["pb-1"]);
  });
});

describe("buildPlaybookEmptyState", () => {
  it("turns an unmatched focused playbook query into operator follow-up links", () => {
    const state = buildPlaybookEmptyState({ totalPlaybooks: 3, visiblePlaybooks: 0, query: "deluge", risk: "high", source: "all" });

    assert.equal(state.title, "Geen playbooks voor deze filter");
    assert.match(state.message, /deluge/);
    assert.deepEqual(state.actions, [
      { label: "Toon alle playbooks", href: "/playbooks" },
      { label: "Command Center", href: "/command-center?query=deluge" },
      { label: "Zoek in Audit", href: "/audit?query=deluge" },
      { label: "Open Safety Center", href: "/safety" },
    ]);
  });

  it("describes an empty catalog without fabricating executable playbooks", () => {
    const state = buildPlaybookEmptyState({ totalPlaybooks: 0, visiblePlaybooks: 0, query: "", risk: "all", source: "all" });

    assert.equal(state.title, "Geen playbooks beschikbaar");
    assert.deepEqual(state.actions, [
      { label: "Command Center", href: "/command-center" },
      { label: "Open Policies", href: "/policies" },
    ]);
  });
});
