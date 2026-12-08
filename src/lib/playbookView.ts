import type { Playbook, SourceType } from "../types/appops.ts";

export interface PlaybookFilterOptions {
  query: string;
  risk: string;
  source: string;
}

export interface PlaybookEmptyStateAction {
  label: string;
  href: string;
}

export interface PlaybookEmptyState {
  title: string;
  message: string;
  actions: PlaybookEmptyStateAction[];
}

export const filterPlaybooks = (
  playbooks: Playbook[],
  options: PlaybookFilterOptions,
): Playbook[] => {
  const query = options.query.trim().toLowerCase();

  return playbooks.filter(playbook => {
    if (options.risk !== "all" && playbook.risk !== options.risk) return false;
    if (options.source !== "all" && !playbook.allowedSources.includes(options.source as SourceType)) return false;
    if (!query) return true;

    return [
      playbook.id,
      playbook.name,
      playbook.description,
      playbook.risk,
      ...playbook.allowedSources,
      ...playbook.requiredConnectors,
      ...playbook.steps,
    ].some(value => String(value).toLowerCase().includes(query));
  });
};

export const buildPlaybookEmptyState = (
  options: { totalPlaybooks: number; visiblePlaybooks: number; query: string; risk: string; source: string },
): PlaybookEmptyState => {
  const query = options.query.trim();

  if (options.totalPlaybooks === 0) {
    return {
      title: "Geen playbooks beschikbaar",
      message: "Er zijn geen playbooks geladen. Playbooks blijven catalogus-only totdat een policy/approval execution design beschikbaar is.",
      actions: [
        { label: "Command Center", href: "/command-center" },
        { label: "Open Policies", href: "/policies" },
      ],
    };
  }

  if (query || options.risk !== "all" || options.source !== "all") {
    return {
      title: "Geen playbooks voor deze filter",
      message: query
        ? `Er is geen playbook gevonden voor "${query}". Gebruik Command Center, Audit of Safety om dezelfde operatorcontext verder te volgen.`
        : "Er zijn playbooks beschikbaar, maar niet voor deze risk/source-combinatie.",
      actions: [
        { label: "Toon alle playbooks", href: "/playbooks" },
        { label: "Command Center", href: query ? `/command-center?query=${encodeURIComponent(query)}` : "/command-center" },
        ...(query ? [{ label: "Zoek in Audit", href: `/audit?query=${encodeURIComponent(query)}` }] : []),
        { label: "Open Safety Center", href: "/safety" },
      ],
    };
  }

  return {
    title: "Geen zichtbare playbooks",
    message: "De huidige selectie bevat geen playbooks. Toon alles of gebruik Command Center voor policy-aware intent preview.",
    actions: [
      { label: "Toon alle playbooks", href: "/playbooks" },
      { label: "Command Center", href: "/command-center" },
    ],
  };
};
