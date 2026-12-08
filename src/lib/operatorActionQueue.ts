import type { Incident, NotificationSummary, SafetyDashboard, SafetySeverity, SetupStatus } from "@/types/appops";

export type OperatorActionSource = "setup" | "safety" | "notifications" | "incidents" | "system";
export type OperatorActionTone = "critical" | "high" | "medium" | "low" | "clear";
export type OperatorQueueStatus = "critical" | "attention" | "clear";

export interface OperatorActionQueueItem {
  id: string;
  source: OperatorActionSource;
  tone: OperatorActionTone;
  title: string;
  description: string;
  href: string;
  meta: string;
}

export interface OperatorActionQueue {
  status: OperatorQueueStatus;
  title: string;
  summaryLabel: string;
  items: OperatorActionQueueItem[];
}

interface BuildOperatorActionQueueInput {
  setup: SetupStatus | null;
  safety: SafetyDashboard | null;
  notifications: NotificationSummary | null;
  incidents: Incident[];
  maxItems?: number;
}

const severityRank: Record<SafetySeverity | string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const toneFromSeverity = (severity: SafetySeverity | string): OperatorActionTone => {
  if (severity === "critical") return "critical";
  if (severity === "high") return "high";
  if (severity === "medium") return "medium";
  return "low";
};

const humanizeActionId = (id: string): string => id
  .replace(/^configure_optional_/, "Configureer ")
  .replace(/^configure_/, "Configureer ")
  .replace(/_/g, " ")
  .replace(/\b\w/g, (char) => char.toUpperCase());

const setupActionHref = (id: string): string => {
  const connector = id.replace(/^configure_optional_/, "").replace(/^configure_/, "");
  if (connector && connector !== id && connector !== "setup") {
    return `/setup?step=connectors&connector=${encodeURIComponent(connector)}`;
  }
  return "/setup";
};

const queueStatus = (items: OperatorActionQueueItem[]): OperatorQueueStatus => {
  if (items.some((item) => item.tone === "critical")) return "critical";
  if (items.some((item) => item.tone === "high" || item.tone === "medium")) return "attention";
  return "clear";
};

export const buildOperatorActionQueue = ({
  setup,
  safety,
  notifications,
  incidents,
  maxItems = 5,
}: BuildOperatorActionQueueInput): OperatorActionQueue => {
  const items: OperatorActionQueueItem[] = [];

  if (setup && (!setup.requiredStepsComplete || !setup.liveReady || setup.blockers.length > 0)) {
    const action = setup.nextActions.find((item) => item.required) ?? setup.nextActions[0];
    items.push({
      id: `setup:${action?.id ?? "required"}`,
      source: "setup",
      tone: "critical",
      title: action ? humanizeActionId(action.id) : "Required setup afronden",
      description: setup.blockers[0] || "Required setup is nog niet live-ready.",
      href: action ? setupActionHref(action.id) : "/setup",
      meta: "required setup",
    });
  }

  if (setup && setup.liveReady && setup.missingOptionalSources.length > 0) {
    const source = setup.missingOptionalSources[0];
    items.push({
      id: `setup:optional:${source}`,
      source: "setup",
      tone: "low",
      title: `Optionele coverage: ${humanizeActionId(source)}`,
      description: "Live-ready blijft groen, maar connectorcoverage kan rijker.",
      href: `/setup?step=connectors&connector=${encodeURIComponent(source)}`,
      meta: `${setup.missingOptionalSources.length} optioneel ontbrekend`,
    });
  }

  const openFindings = (safety?.findings ?? [])
    .filter((finding) => finding.status === "open")
    .sort((a, b) => (severityRank[b.severity] ?? 0) - (severityRank[a.severity] ?? 0));

  for (const finding of openFindings.slice(0, 3)) {
    items.push({
      id: `safety:${finding.id}`,
      source: "safety",
      tone: toneFromSeverity(finding.severity),
      title: finding.title,
      description: finding.description,
      href: finding.suggestedActions.find((action) => action.href)?.href ?? "/safety",
      meta: `${finding.severity} / ${finding.category}`,
    });
  }

  if (notifications && notifications.failedCount > 0) {
    items.push({
      id: "notifications:failed",
      source: "notifications",
      tone: "high",
      title: "Notificatie delivery faalt",
      description: `${notifications.failedCount} notificatie(s) hebben een failed status.`,
      href: "/notifications",
      meta: "delivery",
    });
  } else if (notifications && notifications.unreadCount > 0) {
    items.push({
      id: "notifications:unread",
      source: "notifications",
      tone: "medium",
      title: "Ongelezen notificaties",
      description: `${notifications.unreadCount} dashboardmelding(en) wachten op review.`,
      href: "/notifications",
      meta: "dashboard",
    });
  }

  const openIncidents = incidents
    .filter((incident) => incident.status === "open")
    .sort((a, b) => (severityRank[b.severity] ?? 0) - (severityRank[a.severity] ?? 0));

  for (const incident of openIncidents.slice(0, 2)) {
    items.push({
      id: `incident:${incident.id}`,
      source: "incidents",
      tone: toneFromSeverity(incident.severity),
      title: incident.title,
      description: `${incident.evidence.observed} / expected ${incident.evidence.expected}`,
      href: "/incidents",
      meta: `${incident.severity} incident`,
    });
  }

  const sorted = items
    .sort((a, b) => {
      const rank = { critical: 5, high: 4, medium: 3, low: 2, clear: 1 };
      return rank[b.tone] - rank[a.tone];
    })
    .slice(0, maxItems);

  if (sorted.length === 0) {
    sorted.push({
      id: "system:clear",
      source: "system",
      tone: "clear",
      title: "Geen directe operatoractie",
      description: "Setup, safety, notificaties en incidenten vragen nu geen directe interventie.",
      href: "/safety",
      meta: "clear",
    });
  }

  const status = queueStatus(sorted);
  return {
    status,
    title: status === "critical" ? "Directe operatoractie vereist" : status === "attention" ? "Actiequeue" : "Geen directe actie",
    summaryLabel: sorted.length === 1 && sorted[0].tone === "clear"
      ? "clear"
      : `${sorted.length} ${sorted.length === 1 ? "actie" : "acties"}`,
    items: sorted,
  };
};
