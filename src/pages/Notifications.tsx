import { useCallback, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Bell, BellRing, CheckCircle2, Clock3, Eye, Link2, Loader2, RefreshCw, Save, Send, ShieldAlert, SlidersHorizontal, XCircle } from "lucide-react";
import { appopsClient } from "@/api/appopsClient";
import type { NotificationChannel, NotificationEvent, NotificationRule, NotificationSeverity, NotificationSummary } from "@/types/appops";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { cn } from "@/lib/utils";
import { buildHomeAssistantNotificationActionState, buildNotificationEmptyState, filterNotificationEvents } from "@/lib/homeAssistantNotificationState";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { formatOperatorError } from "@/lib/operatorError";
import { ExternalNotificationChannels } from "@/components/ExternalNotificationChannels";
import { usePermission } from "@/hooks/useUserSession";

const severityTone: Record<NotificationSeverity, string> = {
  info: "border-slate-600 bg-slate-500/10 text-slate-300",
  low: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  medium: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  high: "border-orange-500/30 bg-orange-500/10 text-orange-300",
  critical: "border-rose-500/30 bg-rose-500/10 text-rose-300",
};

const statusTone: Record<string, string> = {
  sent: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  connected: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  queued: "border-blue-500/30 bg-blue-500/10 text-blue-300",
  prepared: "border-blue-500/30 bg-blue-500/10 text-blue-300",
  suppressed: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  missing_config: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  disabled: "border-slate-700 bg-slate-700/30 text-slate-300",
  failed: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  auth_failed: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  unreachable: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  error: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  dismissed: "border-slate-600 bg-slate-500/10 text-slate-300",
};

const sourceLabels: Record<string, string> = {
  safety: "Safety",
  media_pipeline: "Media Pipeline",
  connector: "Connector",
  audit: "Audit",
  inventory: "Inventory",
  setup: "Setup",
};

const channelLabels: Record<string, string> = {
  dashboard: "Dashboard",
  home_assistant: "Home Assistant",
  discord: "Discord",
  telegram: "Telegram",
  email: "E-mail",
};

const NOTIFICATION_EVENT_PAGE_SIZE = 100;

type HomeAssistantForm = {
  enabled: boolean;
  url: string;
  token: string;
  notifyDomain: string;
  notifyService: string;
  target: string;
  verifyTls: boolean;
  timeoutSeconds: string;
  titlePrefix: string;
  dryRun: boolean;
};

const formatTime = (value?: string | null) => {
  if (!value) return "-";
  return new Date(value).toLocaleString();
};

const readSafeConfig = (channel?: NotificationChannel | null) => channel?.safeConfig || channel?.config || {};

const buildHomeAssistantForm = (channel?: NotificationChannel | null): HomeAssistantForm => {
  const config = readSafeConfig(channel);
  return {
    enabled: channel?.enabled ?? false,
    url: String(config.url || ""),
    token: "",
    notifyDomain: String(config.notifyDomain || "notify"),
    notifyService: String(config.notifyService || "notify"),
    target: String(config.target || ""),
    verifyTls: Boolean(config.verifyTls),
    timeoutSeconds: String(config.timeoutSeconds || 10),
    titlePrefix: String(config.titlePrefix || "AppOps"),
    dryRun: Boolean(config.dryRun),
  };
};

const Notifications = () => {
  const unlocked = usePermission("notifications.manage");
  const [searchParams, setSearchParams] = useSearchParams();
  const query = (searchParams.get("query") || "").trim();
  const [summary, setSummary] = useState<NotificationSummary | null>(null);
  const [events, setEvents] = useState<NotificationEvent[]>([]);
  const [rules, setRules] = useState<NotificationRule[]>([]);
  const [channels, setChannels] = useState<NotificationChannel[]>([]);
  const [haForm, setHaForm] = useState<HomeAssistantForm>(buildHomeAssistantForm());
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("active");
  const [loading, setLoading] = useState(true);
  const [eventsLoading, setEventsLoading] = useState(true);
  const [hasMoreEvents, setHasMoreEvents] = useState(false);
  const [working, setWorking] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const dashboardChannel = channels.find(channel => channel.id === "dashboard");
  const homeAssistantChannel = channels.find(channel => channel.id === "home_assistant");
  const homeAssistantActionState = buildHomeAssistantNotificationActionState(homeAssistantChannel, haForm);

  const loadBase = useCallback(async () => {
    const [summaryResult, rulesResult, channelsResult] = await Promise.allSettled([
      appopsClient.getNotificationSummary(),
      appopsClient.getNotificationRules(),
      appopsClient.getNotificationChannels(),
    ] as const);

    const failures = [summaryResult, rulesResult, channelsResult].filter(result => result.status === "rejected");
    if (summaryResult.status === "fulfilled") setSummary(summaryResult.value);
    if (rulesResult.status === "fulfilled") setRules(rulesResult.value);
    if (channelsResult.status === "fulfilled") {
      setChannels(channelsResult.value);
      setHaForm(buildHomeAssistantForm(channelsResult.value.find(channel => channel.id === "home_assistant")));
    }
    setError(failures.length ? "Notification basiscontext deels niet geladen. Event inbox blijft bruikbaar zodra events beschikbaar zijn." : null);
    setLoading(false);
  }, []);

  const loadEvents = useCallback(async (offset = 0) => {
    const append = offset > 0;
    setEventsLoading(true);
    try {
      const page = await appopsClient.getNotificationEvents({
        limit: NOTIFICATION_EVENT_PAGE_SIZE + 1,
        offset,
        includeDismissed: true,
      });
      const pageRows = page.slice(0, NOTIFICATION_EVENT_PAGE_SIZE);
      setEvents(current => {
        if (!append) return pageRows;
        const knownIds = new Set(current.map(event => event.id));
        return [...current, ...pageRows.filter(event => !knownIds.has(event.id))];
      });
      setHasMoreEvents(page.length > NOTIFICATION_EVENT_PAGE_SIZE);
    } catch (eventError) {
      setError(formatOperatorError(eventError, "Notification events laden mislukt."));
    } finally {
      setEventsLoading(false);
    }
  }, []);

  const load = useCallback(async () => {
    await Promise.all([
      loadBase(),
      loadEvents(),
    ]);
  }, [loadBase, loadEvents]);

  useEffect(() => {
    let mounted = true;
    const run = async () => {
      try {
        await Promise.all([
          loadBase(),
          loadEvents(),
        ]);
      } catch (loadError) {
        if (mounted) setError(formatOperatorError(loadError, "Notificaties laden mislukt."));
      } finally {
        if (mounted) {
          setLoading(false);
          setEventsLoading(false);
        }
      }
    };
    void run();
    return () => {
      mounted = false;
    };
  }, [loadBase, loadEvents]);

  const filteredEvents = useMemo(() => {
    return filterNotificationEvents(events, { query, severity: severityFilter, status: statusFilter });
  }, [events, query, severityFilter, statusFilter]);

  const emptyEventState = !eventsLoading && !hasMoreEvents && filteredEvents.length === 0
    ? buildNotificationEmptyState({ totalEvents: events.length, visibleEvents: filteredEvents.length, query, severity: severityFilter, status: statusFilter })
    : null;

  const withWork = async (key: string, action: () => Promise<void>) => {
    setWorking(key);
    try {
      await action();
      setError(null);
    } catch (actionError) {
      setError(formatOperatorError(actionError, "Actie mislukt."));
    } finally {
      setWorking(null);
    }
  };

  const evaluate = (source: "all" | "safety" | "media" | "connectors") => withWork(`evaluate-${source}`, async () => {
    await appopsClient.evaluateNotifications(source);
    await load();
  });

  const markRead = (id: string) => withWork(id, async () => {
    await appopsClient.markNotificationRead(id);
    await load();
  });

  const dismiss = (id: string) => withWork(id, async () => {
    await appopsClient.dismissNotificationEvent(id);
    await load();
  });

  const markAllRead = () => withWork("mark-all", async () => {
    await appopsClient.markAllNotificationsRead();
    await load();
  });

  const toggleRule = (rule: NotificationRule) => withWork(rule.id, async () => {
    await appopsClient.updateNotificationRule(rule.id, { enabled: !rule.enabled });
    await load();
  });

  const toggleRuleChannel = (rule: NotificationRule, channelId: string, checked: boolean) => withWork(`${rule.id}-${channelId}`, async () => {
    const nextChannels = checked
      ? Array.from(new Set([...rule.channels, channelId]))
      : rule.channels.filter(item => item !== channelId);
    await appopsClient.updateNotificationRule(rule.id, { channels: nextChannels.length ? nextChannels : ["dashboard"] });
    await load();
  });

  const saveHomeAssistant = () => withWork("ha-save", async () => {
    await appopsClient.updateNotificationChannel("home_assistant", {
      enabled: haForm.enabled,
      config: {
        url: haForm.url,
        notifyDomain: haForm.notifyDomain,
        notifyService: haForm.notifyService,
        target: haForm.target,
        verifyTls: haForm.verifyTls,
        timeoutSeconds: Number(haForm.timeoutSeconds) || 10,
        titlePrefix: haForm.titlePrefix,
        dryRun: haForm.dryRun,
      },
      ...(haForm.token.trim() ? { token: haForm.token.trim() } : {}),
    } as Partial<NotificationChannel> & { token?: string });
    await load();
  });

  const testConnection = () => withWork("ha-test-connection", async () => {
    await appopsClient.testNotificationChannelConnection("home_assistant");
    await load();
  });

  const sendTestNotification = () => withWork("ha-send-test", async () => {
    await appopsClient.testNotificationChannel("home_assistant");
    await load();
  });

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("notifications")} />
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 xl:flex-row xl:items-end xl:justify-between">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white">Notification Rules</h2>
          <p className="mt-1 text-slate-400">Dashboardmeldingen blijven lokaal; Home Assistant is opt-in, cooldown-aware en secret-safe.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => evaluate("all")} disabled={!unlocked || working !== null} className="bg-blue-600 text-white hover:bg-blue-500">
            {working === "evaluate-all" ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <RefreshCw className="mr-2 h-4 w-4" />} Evaluate all
          </Button>
          <Button onClick={markAllRead} disabled={!unlocked || working !== null || !summary?.unreadCount} variant="outline" className="border-slate-700 bg-slate-950 text-slate-200">
            <CheckCircle2 className="mr-2 h-4 w-4" /> Alles gelezen
          </Button>
        </div>
      </div>

      {error && (
        <Card className="border-rose-500/25 bg-rose-500/5">
          <CardContent className="flex gap-3 p-4 text-sm text-rose-100">
            <ShieldAlert className="mt-0.5 h-4 w-4 text-rose-300" />
            {error}
          </CardContent>
        </Card>
      )}

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <Metric label="Ongelezen" value={summary?.unreadCount ?? 0} icon={<BellRing className="h-4 w-4 text-blue-400" />} />
        <Metric label="Actieve regels" value={summary?.activeRulesCount ?? 0} icon={<SlidersHorizontal className="h-4 w-4 text-emerald-400" />} />
        <Metric label="Suppressed" value={summary?.suppressedCount ?? 0} icon={<Clock3 className="h-4 w-4 text-amber-400" />} />
        <Metric label="Channels" value={summary?.channels.length ?? channels.length} icon={<Bell className="h-4 w-4 text-slate-400" />} />
      </div>

      {query && (
        <Card className="border-blue-500/20 bg-blue-500/5">
          <CardContent className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <p className="text-sm font-bold text-blue-100">Gefilterd op notification context</p>
              <p className="mt-1 text-xs text-blue-200/70">{filteredEvents.length} notificatie(s) gevonden voor `{query}`.</p>
            </div>
            <Button type="button" variant="outline" size="sm" onClick={() => setSearchParams({})} className="border-blue-500/20 bg-slate-950 text-blue-200 hover:bg-blue-500/10">
              Toon alles
            </Button>
          </CardContent>
        </Card>
      )}

      <Tabs defaultValue="events" className="space-y-4">
        <TabsList className="bg-slate-900 text-slate-400">
          <TabsTrigger value="events">Events</TabsTrigger>
          <TabsTrigger value="rules">Rules</TabsTrigger>
          <TabsTrigger value="channels">Channels</TabsTrigger>
        </TabsList>

        <TabsContent value="events" className="space-y-4">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
              <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Event inbox</CardTitle>
              <div className="flex flex-wrap gap-2">
                <Select value={severityFilter} onValueChange={setSeverityFilter}>
                  <SelectTrigger className="w-36 border-slate-800 bg-slate-950 text-slate-200">
                    <SelectValue placeholder="Severity" />
                  </SelectTrigger>
                  <SelectContent className="border-slate-800 bg-slate-950 text-slate-200">
                    {["all", "info", "low", "medium", "high", "critical"].map(value => <SelectItem key={value} value={value}>{value}</SelectItem>)}
                  </SelectContent>
                </Select>
                <Select value={statusFilter} onValueChange={setStatusFilter}>
                  <SelectTrigger className="w-36 border-slate-800 bg-slate-950 text-slate-200">
                    <SelectValue placeholder="Status" />
                  </SelectTrigger>
                  <SelectContent className="border-slate-800 bg-slate-950 text-slate-200">
                    {["active", "all", "sent", "suppressed", "failed", "dismissed"].map(value => <SelectItem key={value} value={value}>{value}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              {eventsLoading && (
                <div className="flex items-center gap-3 rounded-lg border border-blue-500/20 bg-blue-500/5 p-4 text-sm text-blue-100">
                  <Loader2 className="h-4 w-4 animate-spin text-blue-300" />
                  Event inbox laden. Rules, channels en deliverystatus blijven alvast zichtbaar.
                </div>
              )}
              {emptyEventState && (
                <div className="rounded-lg border border-slate-800 bg-slate-950 p-8 text-center">
                  <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-slate-800 bg-slate-900 text-amber-400">
                    <BellRing className="h-5 w-5" />
                  </div>
                  <p className="text-base font-bold text-slate-100">{emptyEventState.title}</p>
                  <p className="mx-auto mt-2 max-w-2xl text-sm leading-6 text-slate-400">{emptyEventState.message}</p>
                  <div className="mt-5 flex flex-wrap justify-center gap-2">
                    {emptyEventState.actions.map(action => (
                      <Button
                        key={`${action.label}-${action.href}`}
                        asChild={action.label !== "Evaluate all"}
                        onClick={action.label === "Evaluate all" ? () => evaluate("all") : undefined}
                        disabled={working !== null || (action.label === "Evaluate all" && !unlocked)}
                        variant="outline"
                        size="sm"
                        className="border-slate-800 bg-slate-900 text-slate-200"
                      >
                        {action.label === "Evaluate all" ? (
                          <span>{working === "evaluate-all" ? "Evalueren..." : action.label}</span>
                        ) : (
                          <Link
                            to={action.href}
                            onClick={() => {
                              if (action.href === "/notifications") {
                                setSearchParams({});
                                setSeverityFilter("all");
                                setStatusFilter("active");
                              }
                            }}
                          >
                            {action.label}
                          </Link>
                        )}
                      </Button>
                    ))}
                  </div>
                </div>
              )}
              {filteredEvents.map(event => (
                <div key={event.id} className={cn("rounded-lg border bg-slate-950 p-4", event.read ? "border-slate-800" : "border-blue-500/30")}>
                  <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge className={severityTone[event.severity]}>{event.severity}</Badge>
                        <Badge className={statusTone[event.status] || statusTone.sent}>{event.status}</Badge>
                        <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">{sourceLabels[event.source] || event.source}</span>
                      </div>
                      <h3 className="mt-3 text-base font-bold text-slate-100">{event.title}</h3>
                      <p className="mt-1 text-sm text-slate-400">{event.message}</p>
                      <p className="mt-2 text-xs text-slate-600">{event.target || "global"} | {event.category || "uncategorized"} | {formatTime(event.createdAt)}</p>
                      {event.channelResults && (
                        <div className="mt-3 flex flex-wrap gap-2">
                          {Object.entries(event.channelResults).map(([channelId, result]) => (
                            <Badge key={channelId} className={statusTone[result.status] || statusTone.prepared}>
                              {channelLabels[channelId] || channelId}: {result.status}{result.reason ? ` (${result.reason})` : ""}
                            </Badge>
                          ))}
                        </div>
                      )}
                    </div>
                    <div className="flex shrink-0 gap-2">
                      {!event.read && (
                        <Button onClick={() => markRead(event.id)} disabled={!unlocked || working !== null} size="sm" variant="outline" className="border-slate-700 bg-slate-900 text-slate-200">
                          <Eye className="mr-2 h-4 w-4" /> Gelezen
                        </Button>
                      )}
                      {event.status !== "dismissed" && (
                        <Button onClick={() => dismiss(event.id)} disabled={!unlocked || working !== null} size="sm" variant="outline" className="border-slate-700 bg-slate-900 text-slate-200">
                          <XCircle className="mr-2 h-4 w-4" /> Dismiss
                        </Button>
                      )}
                    </div>
                  </div>
                </div>
              ))}
              {hasMoreEvents && (
                <div className="flex flex-col items-center gap-2 border-t border-slate-800 pt-4">
                  <Button
                    type="button"
                    variant="outline"
                    disabled={eventsLoading}
                    onClick={() => void loadEvents(events.length)}
                    className="border-slate-700 bg-slate-950 text-slate-200"
                  >
                    {eventsLoading ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Clock3 className="mr-2 h-4 w-4" />}
                    Oudere events laden
                  </Button>
                  <p className="text-xs text-slate-500">{events.length} events geladen; oudere historie blijft op aanvraag bereikbaar.</p>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="rules" className="space-y-4">
          <div className="flex flex-wrap gap-2">
            {(["safety", "connectors", "media"] as const).map(source => (
              <Button key={source} onClick={() => evaluate(source)} disabled={!unlocked || working !== null} variant="outline" className="border-slate-700 bg-slate-950 text-slate-200">
                {working === `evaluate-${source}` ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <RefreshCw className="mr-2 h-4 w-4" />} Evaluate {source}
              </Button>
            ))}
          </div>
          <div className="grid gap-3 xl:grid-cols-2">
            {rules.map(rule => (
              <Card key={rule.id} className="border-slate-800 bg-slate-900/50">
                <CardContent className="space-y-4 p-4">
                  <div className="flex items-start justify-between gap-4">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge className={severityTone[rule.severityMin]}>{rule.severityMin}+</Badge>
                        <Badge className="border-slate-700 bg-slate-950 text-slate-300">{sourceLabels[rule.source] || rule.source}</Badge>
                      </div>
                      <h3 className="mt-3 font-bold text-slate-100">{rule.name}</h3>
                      <p className="mt-1 text-xs text-slate-500">{rule.eventType} | cooldown {Math.round(rule.cooldownSeconds / 60)}m</p>
                      {rule.categories.length > 0 && <p className="mt-1 text-xs text-slate-600">Categories: {rule.categories.join(", ")}</p>}
                    </div>
                    <Switch checked={rule.enabled} onCheckedChange={() => toggleRule(rule)} disabled={!unlocked || working !== null} />
                  </div>
                  <div className="flex flex-wrap gap-3 border-t border-slate-800 pt-3">
                    {channels.map(channel => (
                      <label key={channel.id} className="flex items-center gap-2 text-xs font-semibold text-slate-300">
                        <Checkbox
                          checked={rule.channels.includes(channel.id)}
                          disabled={!unlocked || working !== null || channel.id === "dashboard"}
                          onCheckedChange={checked => toggleRuleChannel(rule, channel.id, Boolean(checked))}
                        />
                        {channelLabels[channel.id] || channel.name}
                      </label>
                    ))}
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        <TabsContent value="channels">
          <div className="space-y-4">
          <div className="grid gap-4 xl:grid-cols-[0.8fr_1.2fr]">
            <Card className="border-slate-800 bg-slate-900/50">
              <CardContent className="p-4">
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <Badge className={statusTone[dashboardChannel?.status || "connected"] || statusTone.connected}>{dashboardChannel?.status || "connected"}</Badge>
                    <h3 className="mt-3 font-bold text-slate-100">Dashboard</h3>
                    <p className="mt-1 text-sm text-slate-400">Lokale inbox en bell count. Altijd beschikbaar en onafhankelijk van externe kanalen.</p>
                  </div>
                  <Bell className="h-5 w-5 text-blue-300" />
                </div>
              </CardContent>
            </Card>

            <Card className="border-slate-800 bg-slate-900/50">
              <CardHeader className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge className={statusTone[homeAssistantChannel?.status || "missing_config"] || statusTone.missing_config}>{homeAssistantChannel?.status || "missing_config"}</Badge>
                    {homeAssistantChannel?.hasSecret && <Badge className="border-emerald-500/30 bg-emerald-500/10 text-emerald-300">secret opgeslagen</Badge>}
                  </div>
                  <CardTitle className="mt-3 text-xl text-slate-100">Home Assistant</CardTitle>
                  <p className="mt-1 text-sm text-slate-400">Notify-service only. Token blijft write-only en wordt niet teruggestuurd.</p>
                </div>
                <Switch aria-label="Home Assistant inschakelen" checked={haForm.enabled} onCheckedChange={checked => setHaForm(form => ({ ...form, enabled: checked }))} disabled={!unlocked} />
              </CardHeader>
              <CardContent className="space-y-4">
                {homeAssistantChannel?.missing?.length ? (
                  <div className="rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-200">
                    Missing: {homeAssistantChannel.missing.join(", ")}
                  </div>
                ) : null}
                <div className="grid gap-4 md:grid-cols-2">
                  <Field id="home-assistant-url" label="HOME_ASSISTANT_URL">
                    <Input id="home-assistant-url" value={haForm.url} onChange={event => setHaForm(form => ({ ...form, url: event.target.value }))} placeholder="http://homeassistant.local:8123" disabled={!unlocked} className="border-slate-800 bg-slate-950 text-slate-100" />
                  </Field>
                  <Field id="home-assistant-token" label="HOME_ASSISTANT_TOKEN">
                    <Input id="home-assistant-token" value={haForm.token} onChange={event => setHaForm(form => ({ ...form, token: event.target.value }))} placeholder={homeAssistantChannel?.hasSecret ? "Nieuwe token optioneel" : "Long-lived access token"} type="password" disabled={!unlocked} className="border-slate-800 bg-slate-950 text-slate-100" />
                  </Field>
                  <Field id="home-assistant-domain" label="Notify domain">
                    <Input id="home-assistant-domain" value={haForm.notifyDomain} onChange={event => setHaForm(form => ({ ...form, notifyDomain: event.target.value }))} disabled={!unlocked} className="border-slate-800 bg-slate-950 text-slate-100" />
                  </Field>
                  <Field id="home-assistant-service" label="Notify service">
                    <Input id="home-assistant-service" value={haForm.notifyService} onChange={event => setHaForm(form => ({ ...form, notifyService: event.target.value }))} disabled={!unlocked} className="border-slate-800 bg-slate-950 text-slate-100" />
                  </Field>
                  <Field id="home-assistant-target" label="Target optioneel">
                    <Input id="home-assistant-target" value={haForm.target} onChange={event => setHaForm(form => ({ ...form, target: event.target.value }))} placeholder="operator_phone" disabled={!unlocked} className="border-slate-800 bg-slate-950 text-slate-100" />
                  </Field>
                  <Field id="home-assistant-title" label="Title prefix">
                    <Input id="home-assistant-title" value={haForm.titlePrefix} onChange={event => setHaForm(form => ({ ...form, titlePrefix: event.target.value }))} disabled={!unlocked} className="border-slate-800 bg-slate-950 text-slate-100" />
                  </Field>
                  <Field id="home-assistant-timeout" label="Timeout seconden">
                    <Input id="home-assistant-timeout" value={haForm.timeoutSeconds} onChange={event => setHaForm(form => ({ ...form, timeoutSeconds: event.target.value }))} inputMode="numeric" disabled={!unlocked} className="border-slate-800 bg-slate-950 text-slate-100" />
                  </Field>
                  <div className="grid gap-3 rounded-md border border-slate-800 bg-slate-950 p-3">
                    <label className="flex items-center justify-between gap-3 text-sm text-slate-200">
                      Verify TLS
                      <Switch checked={haForm.verifyTls} onCheckedChange={checked => setHaForm(form => ({ ...form, verifyTls: checked }))} disabled={!unlocked} />
                    </label>
                    <label className="flex items-center justify-between gap-3 text-sm text-slate-200">
                      Dry run
                      <Switch checked={haForm.dryRun} onCheckedChange={checked => setHaForm(form => ({ ...form, dryRun: checked }))} disabled={!unlocked} />
                    </label>
                  </div>
                </div>
                <div className="flex flex-wrap gap-2 border-t border-slate-800 pt-4">
                  <Button onClick={saveHomeAssistant} disabled={!unlocked || working !== null} className="bg-blue-600 text-white hover:bg-blue-500">
                    {working === "ha-save" ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Save className="mr-2 h-4 w-4" />} Save config
                  </Button>
                  <Button onClick={testConnection} disabled={!unlocked || working !== null} variant="outline" className="border-slate-700 bg-slate-950 text-slate-200">
                    {working === "ha-test-connection" ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Link2 className="mr-2 h-4 w-4" />} Test connection
                  </Button>
                  <Button
                    onClick={sendTestNotification}
                    disabled={!unlocked || working !== null || !homeAssistantActionState.deliveryReady}
                    title={homeAssistantActionState.sendDisabledReason || homeAssistantActionState.modeCopy}
                    variant="outline"
                    className="border-slate-700 bg-slate-950 text-slate-200 disabled:cursor-not-allowed disabled:text-slate-600"
                  >
                    {working === "ha-send-test" ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Send className="mr-2 h-4 w-4" />} {homeAssistantActionState.sendLabel}
                  </Button>
                </div>
                <div className={cn(
                  "rounded-md border p-3 text-xs",
                  homeAssistantActionState.deliveryReady
                    ? "border-emerald-500/20 bg-emerald-500/5 text-emerald-100/80"
                    : "border-amber-500/20 bg-amber-500/5 text-amber-100/80"
                )}>
                  <p className="font-bold text-slate-100">Home Assistant delivery test</p>
                  <p className="mt-1">{homeAssistantActionState.sendDisabledReason || homeAssistantActionState.modeCopy}</p>
                </div>
                <div className="grid gap-1 text-xs text-slate-500">
                  <span>Laatste test: {formatTime(homeAssistantChannel?.lastTestAt)}</span>
                  <span>Laatste send: {formatTime(homeAssistantChannel?.lastSentAt)}</span>
                  {homeAssistantChannel?.lastError && <span className="text-rose-300">Laatste fout: {homeAssistantChannel.lastError}</span>}
                </div>
              </CardContent>
            </Card>
          </div>
          <ExternalNotificationChannels channels={channels} working={working} run={withWork} reload={loadBase} />
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
};

const Metric = ({ label, value, icon }: { label: string; value: number; icon: ReactNode }) => (
  <Card className="border-slate-800 bg-slate-900/50">
    <CardContent className="pt-6">
      <div className="flex items-center justify-between">
        <p className="text-xs font-bold uppercase tracking-wider text-slate-500">{label}</p>
        {icon}
      </div>
      <div className="mt-2 text-3xl font-bold text-white">{value}</div>
    </CardContent>
  </Card>
);

const Field = ({ id, label, children }: { id: string; label: string; children: ReactNode }) => (
  <div className="space-y-2">
    <Label htmlFor={id} className="text-xs font-bold uppercase tracking-wider text-slate-500">{label}</Label>
    {children}
  </div>
);

export default Notifications;
