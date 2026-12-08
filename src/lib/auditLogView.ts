import type { AuditEvent } from "@/types/appops";

export const DEFAULT_AUDIT_LIMIT = 100;

export interface AuditEmptyStateAction {
  label: string;
  href: string;
}

export interface AuditEmptyState {
  title: string;
  message: string;
  actions: AuditEmptyStateAction[];
}

export const filterAuditLogs = (
  logs: AuditEvent[],
  options: { query: string; source: string },
): AuditEvent[] => {
  const query = options.query.trim().toLowerCase();

  return logs.filter(log => {
    const matchesSource = options.source === "all" || log.source === options.source;
    if (!matchesSource) return false;
    if (!query) return true;

    const metadata = log.details?.metadata ? JSON.stringify(log.details.metadata) : "";
    return [
      log.id,
      log.action,
      log.target,
      log.user,
      log.connector,
      log.details?.reason || "",
      metadata,
    ].some(value => value.toLowerCase().includes(query));
  });
};

export const getVisibleAuditLogs = (
  logs: AuditEvent[],
  options: { expanded: boolean; limit?: number },
): AuditEvent[] => {
  if (options.expanded) {
    return logs;
  }

  return logs.slice(0, options.limit ?? DEFAULT_AUDIT_LIMIT);
};

export const buildAuditEmptyState = (
  options: { totalLogs: number; filteredLogs: number; query: string; source: string },
): AuditEmptyState => {
  const query = options.query.trim();
  const sourceFiltered = options.source !== "all";

  if (options.totalLogs === 0) {
    return {
      title: "Nog geen audit-events",
      message: "Er zijn nog geen audit-events beschikbaar. Nieuwe policy-, setup- en actie-events verschijnen hier zodra ze plaatsvinden.",
      actions: [],
    };
  }

  if (query) {
    return {
      title: "Geen audit-events voor deze filter",
      message: `Er zijn geen audit-events gevonden voor "${query}". Wis de filter of zoek dezelfde referentie in Jobs wanneer je een job-id volgt.`,
      actions: [
        { label: "Wis filter", href: "/audit" },
        { label: "Zoek in Jobs", href: `/jobs?query=${encodeURIComponent(query)}` },
      ],
    };
  }

  if (sourceFiltered && options.filteredLogs === 0) {
    return {
      title: "Geen audit-events voor deze bron",
      message: `Er zijn audit-events aanwezig, maar niet voor bron "${options.source}". Toon alle bronnen om de volledige geschiedenis te zien.`,
      actions: [{ label: "Toon alle bronnen", href: "/audit" }],
    };
  }

  return {
    title: "Geen audit-events zichtbaar",
    message: "De huidige selectie bevat geen zichtbare audit-events. Pas de filter aan of toon alle events.",
    actions: [{ label: "Wis filter", href: "/audit" }],
  };
};
