import type { NotificationChannel, NotificationEvent } from "@/types/appops";

type HomeAssistantFormState = {
  enabled: boolean;
  dryRun: boolean;
};

export interface HomeAssistantNotificationActionState {
  deliveryReady: boolean;
  sendDisabledReason: string | null;
  sendLabel: string;
  modeCopy: string;
}

export interface NotificationEventFilterOptions {
  query: string;
  severity: string;
  status: string;
}

export interface NotificationEmptyStateAction {
  label: string;
  href: string;
}

export interface NotificationEmptyState {
  title: string;
  message: string;
  actions: NotificationEmptyStateAction[];
}

export const buildHomeAssistantNotificationActionState = (
  channel: NotificationChannel | undefined | null,
  form: HomeAssistantFormState,
): HomeAssistantNotificationActionState => {
  const missing = channel?.missing || [];
  const savedEnabled = Boolean(channel?.enabled);
  const connected = channel?.status === "connected";
  const formHasUnsavedEnabledChange = form.enabled !== savedEnabled;
  const formHasUnsavedDryRunChange = Boolean(channel?.safeConfig?.dryRun) !== form.dryRun;

  if (missing.length > 0) {
    return {
      deliveryReady: false,
      sendDisabledReason: `Vul eerst ${missing.join(", ")} in en sla de configuratie op.`,
      sendLabel: "Send test notification",
      modeCopy: "Home Assistant delivery is nog niet compleet.",
    };
  }

  if (!savedEnabled) {
    return {
      deliveryReady: false,
      sendDisabledReason: form.enabled
        ? "Sla de enabled Home Assistant-configuratie eerst op voordat je een testnotificatie stuurt."
        : "Home Assistant delivery staat disabled; enable en save eerst om externe notificaties te testen.",
      sendLabel: "Send test notification",
      modeCopy: "Dashboardmeldingen blijven lokaal; Home Assistant verstuurt niets zolang het kanaal disabled is.",
    };
  }

  if (!connected) {
    return {
      deliveryReady: false,
      sendDisabledReason: "Test de Home Assistant-verbinding eerst totdat het kanaal connected is.",
      sendLabel: "Send test notification",
      modeCopy: "Home Assistant is enabled maar nog niet bevestigd als connected.",
    };
  }

  if (formHasUnsavedEnabledChange || formHasUnsavedDryRunChange) {
    return {
      deliveryReady: false,
      sendDisabledReason: "Sla je Home Assistant-wijzigingen eerst op voordat je de test uitvoert.",
      sendLabel: form.dryRun ? "Dry-run test notification" : "Send test notification",
      modeCopy: "Er staan lokale wijzigingen klaar; de test gebruikt alleen opgeslagen configuratie.",
    };
  }

  return {
    deliveryReady: true,
    sendDisabledReason: null,
    sendLabel: form.dryRun ? "Dry-run test notification" : "Send test notification",
    modeCopy: form.dryRun
      ? "Dry run is actief; de test schrijft audit/status maar verstuurt geen externe notify-call."
      : "Deze knop stuurt een expliciete Home Assistant testnotificatie en schrijft een audit-event.",
  };
};

export const filterNotificationEvents = (
  events: NotificationEvent[],
  options: NotificationEventFilterOptions,
): NotificationEvent[] => {
  const query = options.query.trim().toLowerCase();

  return events.filter(event => {
    if (options.severity !== "all" && event.severity !== options.severity) return false;
    if (options.status === "active" && event.status === "dismissed") return false;
    if (options.status !== "all" && options.status !== "active" && event.status !== options.status) return false;
    if (!query) return true;

    const channelResultText = event.channelResults
      ? Object.entries(event.channelResults)
        .map(([channelId, result]) => [channelId, result.status, result.reason || "", result.detail || "", ...(result.missing || [])].join(" "))
        .join(" ")
      : "";

    return [
      event.id,
      event.ruleId,
      event.source,
      event.eventType,
      event.severity,
      event.title,
      event.message,
      event.category || "",
      event.target || "",
      event.status,
      event.reason || "",
      event.dedupeKey,
      ...event.channels,
      channelResultText,
    ].some(value => value.toLowerCase().includes(query));
  });
};

export const buildNotificationEmptyState = (
  options: { totalEvents: number; visibleEvents: number; query: string; severity: string; status: string },
): NotificationEmptyState => {
  const query = options.query.trim();

  if (options.totalEvents === 0) {
    return {
      title: "Geen notificaties",
      message: "Er staan nog geen notificaties in de lokale inbox. Evalueer regels of open Safety Center om nieuwe read-only signalen te bekijken.",
      actions: [
        { label: "Evaluate all", href: "/notifications" },
        { label: "Open Safety Center", href: "/safety" },
      ],
    };
  }

  if (query || options.severity !== "all" || options.status !== "active") {
    return {
      title: "Geen notificaties voor deze filter",
      message: query
        ? `Er zijn geen notificaties gevonden voor "${query}". Controleer setup, audit of toon alle notificaties om de lokale inbox te heropenen.`
        : "Er zijn notificaties aanwezig, maar niet voor deze severity/status-combinatie.",
      actions: [
        { label: "Toon alle notificaties", href: "/notifications" },
        { label: "Open setup", href: "/setup?step=voice" },
        ...(query ? [{ label: "Zoek in Audit", href: `/audit?query=${encodeURIComponent(query)}` }] : []),
      ],
    };
  }

  return {
    title: "Geen actieve notificaties",
    message: "Alle notificaties zijn gelezen, dismissed of momenteel niet actief. Dashboardmeldingen blijven lokaal beschikbaar wanneer nieuwe signalen ontstaan.",
    actions: [
      { label: "Toon alles", href: "/notifications" },
      { label: "Open Safety Center", href: "/safety" },
    ],
  };
};
