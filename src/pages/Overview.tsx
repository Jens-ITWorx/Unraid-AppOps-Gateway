import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { appopsClient } from "@/api/appopsClient";
import { StatusChip } from "@/components/StatusChip";
import { RiskBadge } from "@/components/RiskBadge";
import { cn } from "@/lib/utils";
import { selectTopSafetyIssue } from "@/lib/overviewTopIssue";
import { buildOperatorActionQueue, type OperatorActionTone } from "@/lib/operatorActionQueue";
import { buildSystemLoadChartData, formatSampleTime, metricRefreshInterval } from "@/lib/systemLoadChartView";
import { formatUptimeLabel } from "@/lib/systemSummaryView";
import { 
  Activity, 
  Box, 
  HardDrive, 
  AlertTriangle, 
  Zap,
  ArrowUpRight,
  ShieldCheck,
  Server,
  Cpu,
  FileSearch,
  BellRing,
  GitBranch,
} from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { Link } from "react-router-dom";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { SystemLoadSvgChart } from "@/components/SystemLoadSvgChart";

const severityTone = {
  critical: "border-rose-500/30 bg-rose-500/10 text-rose-200",
  high: "border-orange-500/30 bg-orange-500/10 text-orange-200",
  medium: "border-amber-500/30 bg-amber-500/10 text-amber-200",
  low: "border-blue-500/30 bg-blue-500/10 text-blue-200",
  info: "border-slate-600 bg-slate-800 text-slate-200",
};

const queueToneClass: Record<OperatorActionTone, string> = {
  critical: "border-rose-500/30 bg-rose-500/10 text-rose-100",
  high: "border-orange-500/30 bg-orange-500/10 text-orange-100",
  medium: "border-amber-500/30 bg-amber-500/10 text-amber-100",
  low: "border-blue-500/30 bg-blue-500/10 text-blue-100",
  clear: "border-emerald-500/30 bg-emerald-500/10 text-emerald-100",
};

const overviewCardLinkClass = "block h-full rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950";

const formatLastAction = (value: string) => {
  const [action, reference] = value.split(" -> ");
  return {
    label: action.replace(/[._]/g, " "),
    reference: reference ? `${reference.slice(0, 12)}…` : null,
  };
};

const Overview = () => {
  const [loadWindowMinutes, setLoadWindowMinutes] = useState(15);
  const summaryQuery = useQuery({ queryKey: ['system-summary'], queryFn: () => appopsClient.getSystemSummary(), refetchInterval: 10_000 });
  const statisticsQuery = useQuery({ queryKey: ['statistics-summary'], queryFn: () => appopsClient.getStatisticsSummary(), refetchInterval: () => metricRefreshInterval(document.visibilityState) });
  const appsQuery = useQuery({ queryKey: ['apps', 'compact'], queryFn: () => appopsClient.getApps(), refetchInterval: 30_000 });
  const incidentsQuery = useQuery({ queryKey: ['incidents'], queryFn: () => appopsClient.getIncidents(), refetchInterval: 30_000 });
  const auditQuery = useQuery({ queryKey: ['audit', 'recent'], queryFn: () => appopsClient.getAuditLogs(5), refetchInterval: 30_000 });
  const notificationsQuery = useQuery({ queryKey: ['notifications-summary'], queryFn: () => appopsClient.getNotificationSummary(), refetchInterval: 30_000 });
  const setupQuery = useQuery({ queryKey: ['setup-status'], queryFn: () => appopsClient.getSetupStatus(), refetchInterval: 60_000 });
  const storageQuery = useQuery({ queryKey: ['storage-summary'], queryFn: () => appopsClient.getStorageSummary(), refetchInterval: 60_000 });
  const safetyQuery = useQuery({ queryKey: ['safety-dashboard'], queryFn: () => appopsClient.getSafetyDashboard(), refetchInterval: 60_000 });
  const giteaActionsQuery = useQuery({
    queryKey: ['gitea-actions-status'],
    queryFn: () => appopsClient.getGiteaActionsStatus(),
    refetchInterval: () => document.visibilityState === 'visible' ? 30_000 : false,
  });

  const summary = summaryQuery.data ?? null;
  const apps = appsQuery.data ?? [];
  const incidents = useMemo(() => incidentsQuery.data ?? [], [incidentsQuery.data]);
  const audit = auditQuery.data ?? [];
  const safetyDashboard = safetyQuery.data ?? null;
  const notifications = notificationsQuery.data ?? null;
  const setupStatus = setupQuery.data ?? null;
  const statistics = statisticsQuery.data ?? null;
  const storage = storageQuery.data ?? null;
  const giteaActions = giteaActionsQuery.data ?? null;
  const latestAction = summary?.lastAction ? formatLastAction(summary.lastAction) : null;
  const loading = [summaryQuery, statisticsQuery, appsQuery, incidentsQuery, auditQuery, storageQuery]
    .every(query => query.isPending);

  const safety = safetyDashboard?.summary ?? null;
  const topIssue = useMemo(() => selectTopSafetyIssue(safetyDashboard?.findings ?? []), [safetyDashboard]);
  const topIssueHref = topIssue?.suggestedActions.find((action) => action.href)?.href ?? "/safety";
  const systemLoadChart = useMemo(() => buildSystemLoadChartData(statistics, loadWindowMinutes), [statistics, loadWindowMinutes]);
  const operatorQueue = useMemo(() => buildOperatorActionQueue({
    setup: setupStatus,
    safety: safetyDashboard,
    notifications,
    incidents,
  }), [setupStatus, safetyDashboard, notifications, incidents]);
  const setupProblems = Boolean(setupStatus && (!setupStatus.requiredStepsComplete || !setupStatus.liveReady || setupStatus.blockers.length > 0));
  const actionItems = operatorQueue.items
    .filter((item) => item.tone !== "clear")
    .filter((item) => item.source !== "setup" || setupProblems);
  const topIssueAlreadyInQueue = Boolean(topIssue && actionItems.some((item) => item.id === `safety:${topIssue.id}`));

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("overview")} />
      </div>
    );
  }

  const healthyApps = apps.filter(a => a.status === 'healthy').length;
  const appHealthPercent = apps.length ? Math.round((healthyApps / apps.length) * 100) : 0;
  const chartData = systemLoadChart.points;
  const openIncidents = incidents.filter((incident) => incident.status === "open");
  const criticalSafetyCount = safety?.criticalCount ?? 0;
  const highSafetyCount = safety?.highCount ?? 0;
  const storageCacheUsage = storage?.cacheUsage ?? summary?.cacheUsage ?? 0;
  const unreadNotifications = notifications?.unreadCount ?? 0;

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Live control plane</p>
          <h2>Systeem Overzicht</h2>
          {latestAction ? (
            <p className="mt-1 min-w-0 text-sm text-slate-400" title={summary?.lastAction}>
              Laatste actie <span className="font-medium text-blue-200">{latestAction.label}</span>
              {latestAction.reference && <span className="ml-2 font-mono text-[10px] text-slate-500">{"\u00b7 "}{latestAction.reference}</span>}
            </p>
          ) : (
            <p className="mt-1 text-sm text-slate-400">Live status, acties en aandachtspunten staan klaar.</p>
          )}
        </div>
        <div className="grid w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:flex-wrap sm:gap-3 md:justify-end">
          <Link to="/ai/remediation-planner" className="min-w-0">
            <Button variant="outline" size="sm" className="w-full bg-slate-900 border-slate-800 text-slate-300 hover:bg-slate-800 sm:w-auto">
              <FileSearch className="w-4 h-4 mr-2" /> Remediation
            </Button>
          </Link>
          <Link to="/ai/security-reviewer" className="min-w-0">
            <Button variant="outline" size="sm" className="w-full bg-slate-900 border-slate-800 text-slate-300 hover:bg-slate-800 sm:w-auto">
              <FileSearch className="w-4 h-4 mr-2" /> AI Security
            </Button>
          </Link>
          <Link to="/unraid" className="min-w-0">
            <Button variant="outline" size="sm" className="w-full bg-slate-900 border-slate-800 text-slate-300 hover:bg-slate-800 sm:w-auto">
              <Activity className="w-4 h-4 mr-2" /> Systeem Check
            </Button>
          </Link>
          <Link to="/command-center" className="min-w-0">
            <Button size="sm" className="w-full bg-blue-600 hover:bg-blue-500 text-white sm:w-auto">
              <Zap className="w-4 h-4 mr-2" /> Command Center
            </Button>
          </Link>
        </div>
      </div>

      {actionItems.length > 0 && (
      <Card className={cn(
        "signal-rail border-slate-800 bg-slate-900/60",
        operatorQueue.status === "critical" ? "[&:before]:bg-rose-500" :
          operatorQueue.status === "attention" ? "[&:before]:bg-amber-500" :
            "[&:before]:bg-emerald-500"
      )}>
        <CardContent className="p-5">
          <div className="flex flex-col gap-5 xl:flex-row xl:items-start xl:justify-between">
            <div className="min-w-0 xl:max-w-sm">
              <div className="flex flex-wrap items-center gap-2">
                <p className="text-xs font-bold uppercase tracking-wider text-slate-500">Wat nu?</p>
                <span className={cn(
                  "rounded border px-2 py-0.5 text-[10px] font-bold uppercase",
                  operatorQueue.status === "critical" ? "border-rose-500/30 bg-rose-500/10 text-rose-200" :
                    operatorQueue.status === "attention" ? "border-amber-500/30 bg-amber-500/10 text-amber-200" :
                      "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
                )}>
                  {operatorQueue.summaryLabel}
                </span>
              </div>
              <h3 className="mt-2 text-xl font-bold text-white">{operatorQueue.title}</h3>
              <p className="mt-2 text-sm leading-6 text-slate-400">
                Prioriteiten uit live setup, Safety, notificaties en incidenten. Dit paneel verschijnt alleen bij echte aandachtspunten.
              </p>
            </div>

            <div className="grid flex-1 gap-3 md:grid-cols-2 2xl:grid-cols-4">
              {actionItems.map((item) => (
                <Link key={item.id} to={item.href}>
                  <div className={cn(
                    "h-full rounded border p-4 transition-colors hover:border-blue-500/40",
                    queueToneClass[item.tone]
                  )}>
                    <div className="flex items-start justify-between gap-3">
                      <span className="rounded bg-slate-950/50 px-2 py-1 text-[10px] font-bold uppercase tracking-wider text-slate-300">
                        {item.source}
                      </span>
                      <ArrowUpRight className="h-4 w-4 shrink-0 opacity-70" />
                    </div>
                    <h4 className="mt-3 text-sm font-bold text-white">{item.title}</h4>
                    <p className="mt-2 line-clamp-2 text-xs leading-5 text-slate-300">{item.description}</p>
                    <p className="mt-3 text-[10px] font-bold uppercase tracking-wider text-slate-500">{item.meta}</p>
                  </div>
                </Link>
              ))}
            </div>
          </div>
        </CardContent>
      </Card>
      )}

      {topIssue && !topIssueAlreadyInQueue && (
      <Card className={cn(
        "bg-slate-900/50 border-slate-800",
        "border-l-4 border-l-amber-500"
      )}>
        <CardContent className="pt-6">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <p className="text-xs font-bold uppercase tracking-wider text-slate-500">Top issue</p>
                <span className={cn("rounded border px-2 py-0.5 text-[10px] font-bold uppercase", severityTone[topIssue.severity])}>
                  {topIssue.severity}
                </span>
                {safetyDashboard?.cache && (
                  <span className="text-[10px] font-medium uppercase text-slate-600">
                    {safetyDashboard.cache.source}
                  </span>
                )}
              </div>
              <h3 className="mt-2 text-lg font-bold text-white">
                {topIssue.title}
              </h3>
              <p className="mt-1 max-w-3xl text-sm text-slate-400">
                {topIssue.description}
              </p>
              <div className="mt-3 flex flex-wrap gap-2 text-[10px] font-bold uppercase tracking-wider text-slate-500">
                <span>{topIssue.category}</span>
                <span>/</span>
                <span>{topIssue.affectedResources.slice(0, 3).join(", ") || "safety-center"}</span>
              </div>
            </div>
            <Link to={topIssueHref}>
              <Button className="w-full bg-blue-600 text-white hover:bg-blue-500 lg:w-auto">
                Open actie <ArrowUpRight className="ml-2 h-4 w-4" />
              </Button>
            </Link>
          </div>
        </CardContent>
      </Card>
      )}

      {giteaActions && giteaActions.status !== "missing_config" && (
        <Card className={cn(
          "signal-rail border-slate-800 bg-slate-900/60",
          giteaActions.severity === "critical" ? "[&:before]:bg-rose-500" :
            giteaActions.severity === "warning" ? "[&:before]:bg-amber-500" :
              "[&:before]:bg-emerald-500"
        )}>
          <CardContent className="p-5">
            <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
              <div className="flex min-w-0 items-start gap-3">
                <div className="rounded bg-slate-950 p-2 text-blue-300"><GitBranch className="h-5 w-5" /></div>
                <div>
                  <p className="text-xs font-bold uppercase tracking-wider text-slate-500">Gitea Actions</p>
                  <h3 className="mt-1 text-lg font-bold text-white">
                    {giteaActions.summary?.online ?? 0}/{giteaActions.summary?.total ?? 0} runners online
                  </h3>
                  <p className="mt-1 text-sm text-slate-400">
                    {giteaActions.queue.queued} queued · {giteaActions.queue.inProgress} actief
                    {giteaActions.queue.oldestQueuedAgeSeconds !== null && ` · oudste job sinds aanmaak ${Math.ceil(giteaActions.queue.oldestQueuedAgeSeconds / 60)} min`}
                  </p>
                  {giteaActions.queue.blockedByRunnerLabels.length > 0 && (
                    <p className="mt-2 text-xs font-semibold text-rose-300">
                      Geen online runner voor: {giteaActions.queue.blockedByRunnerLabels.join(", ")}
                      {giteaActions.queue.sampleTruncated && " (begrensde steekproef)"}
                    </p>
                  )}
                  {(giteaActions.queue.staleActiveRunnerLabels?.length ?? 0) > 0 && (
                    <p className="mt-2 text-xs font-semibold text-amber-300">
                      Te lang actief op: {giteaActions.queue.staleActiveRunnerLabels?.join(", ")}
                    </p>
                  )}
                </div>
              </div>
              {giteaActions.recommendedAction?.intent === 'container.restart' ? (
                <Button asChild className="bg-amber-600 text-white hover:bg-amber-500">
                  <Link to={`/command-center?query=${encodeURIComponent(`container.restart ${giteaActions.recommendedAction.target}`)}`}>
                    Controleer runnerrestart <ArrowUpRight className="ml-2 h-4 w-4" />
                  </Link>
                </Button>
              ) : giteaActions.recommendedAction?.intent === 'runner.recover' ? (
                <span
                  className="rounded border border-amber-500/30 bg-amber-500/10 px-3 py-1 text-xs font-bold text-amber-200"
                  title={giteaActions.recommendedAction.reason}
                >
                  Schedulerherstel aanbevolen
                </span>
              ) : (
                <span className={cn(
                  "rounded border px-3 py-1 text-xs font-bold uppercase",
                  giteaActions.severity === "healthy" ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200" : "border-amber-500/30 bg-amber-500/10 text-amber-200"
                )}>
                  {giteaActions.severity}
                </span>
              )}
            </div>
          </CardContent>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <Link to="/unraid" aria-label="Server Health openen in Unraid" className={overviewCardLinkClass}>
        <Card className="h-full transition-colors hover:border-blue-500/40">
          <CardContent className="p-4">
            <div className="flex items-center justify-between mb-2">
              <p className="data-label text-slate-500">Server Health</p>
              <Server className={cn("w-4 h-4", summary?.unraidStatus === 'connected' ? "text-emerald-500" : "text-rose-500")} />
            </div>
            <div className="flex items-baseline justify-between gap-2">
              <h3 className="font-mono text-2xl font-semibold text-white">{summary?.unraidStatus === 'connected' ? 'Online' : 'Offline'}</h3>
              <span className="whitespace-nowrap font-mono text-[9px] font-semibold text-emerald-500">UPTIME {formatUptimeLabel(summary?.uptime)}</span>
            </div>
            <div className="mt-4 h-1 w-full bg-slate-800 rounded-full overflow-hidden">
              <div className={cn("h-full", summary?.unraidStatus === 'connected' ? "bg-emerald-500" : "bg-rose-500")} style={{ width: summary?.unraidStatus === 'connected' ? "100%" : "0%" }} />
            </div>
          </CardContent>
        </Card>
        </Link>

        <Link to="/apps" aria-label="App Status openen in Apps" className={overviewCardLinkClass}>
        <Card className="h-full transition-colors hover:border-blue-500/40">
          <CardContent className="p-4">
            <div className="flex items-center justify-between mb-2">
              <p className="data-label text-slate-500">App Status</p>
              <Box className="w-4 h-4 text-blue-500" />
            </div>
            <div className="flex items-baseline gap-2">
              <h3 className="font-mono text-2xl font-semibold text-white">{appsQuery.isPending ? "—" : `${healthyApps}/${apps.length}`}</h3>
              <span className="text-[10px] text-blue-500 font-bold">{appsQuery.isPending ? "LADEN" : "GEZOND"}</span>
            </div>
            <div className="mt-4 h-1 w-full bg-slate-800 rounded-full overflow-hidden">
              <div className="h-full bg-blue-500" style={{ width: `${appHealthPercent}%` }} />
            </div>
          </CardContent>
        </Card>
        </Link>

        <Link to="/storage" aria-label="Storage Usage openen in Storage & Volumes" className={overviewCardLinkClass}>
        <Card className="h-full transition-colors hover:border-blue-500/40">
          <CardContent className="p-4">
            <div className="flex items-center justify-between mb-2">
              <p className="data-label text-slate-500">Storage Usage</p>
              <HardDrive className="w-4 h-4 text-amber-500" />
            </div>
            <div className="flex items-baseline gap-2">
              <h3 className="font-mono text-2xl font-semibold text-white">{storageQuery.isPending ? "—" : `${storageCacheUsage}%`}</h3>
              <span className="text-[10px] text-amber-500 font-bold">{storageQuery.isPending ? "LADEN" : "CACHE"}</span>
            </div>
            <div className="mt-4 h-1 w-full bg-slate-800 rounded-full overflow-hidden">
              <div className="h-full bg-amber-500" style={{ width: `${storageCacheUsage}%` }} />
            </div>
          </CardContent>
        </Card>
        </Link>

        <Link to="/incidents" aria-label="Incidenten openen" className={overviewCardLinkClass}>
        <Card className="h-full transition-colors hover:border-blue-500/40">
          <CardContent className="p-4">
            <div className="flex items-center justify-between mb-2">
              <p className="data-label text-slate-500">Incidenten</p>
              <AlertTriangle className={summary?.openIncidents && summary.openIncidents > 0 ? "w-4 h-4 text-rose-500 animate-pulse" : "w-4 h-4 text-slate-500"} />
            </div>
            <div className="flex items-baseline gap-2">
              <h3 className="font-mono text-2xl font-semibold text-white">{openIncidents.length}</h3>
              <span className={openIncidents.length > 0 ? "text-[10px] text-rose-500 font-bold" : "text-[10px] text-slate-500 font-bold"}>
                {openIncidents.length > 0 ? 'ACTIE VEREIST' : 'GEEN'}
              </span>
            </div>
            <div className="mt-4 h-1 w-full bg-slate-800 rounded-full overflow-hidden">
              <div className={cn("h-full", openIncidents.length > 0 ? "bg-rose-500" : "bg-slate-700")} style={{ width: openIncidents.length > 0 ? '100%' : '0%' }} />
            </div>
          </CardContent>
        </Card>
        </Link>

        <Link to="/safety">
          <Card className="h-full transition-colors hover:border-blue-500/40">
            <CardContent className="p-4">
              <div className="flex items-center justify-between mb-2">
                <p className="data-label text-slate-500">Safety Score</p>
                <ShieldCheck className={cn("w-4 h-4", safety?.status === 'critical' ? "text-rose-500" : safety?.status === 'healthy' ? "text-emerald-500" : "text-blue-500")} />
              </div>
              <div className="flex items-baseline gap-2">
                <h3 className="font-mono text-2xl font-semibold text-white">{safetyQuery.isPending ? "—" : safety?.score ?? "—"}</h3>
                <span className="text-[10px] text-blue-500 font-bold uppercase">{safetyQuery.isPending ? "LADEN" : safety?.status ?? "ONBEKEND"}</span>
              </div>
              <div className="mt-4 h-1 w-full bg-slate-800 rounded-full overflow-hidden">
                <div className="h-full bg-blue-500" style={{ width: `${safety?.score ?? 0}%` }} />
              </div>
              <p className="mt-3 text-[10px] text-slate-500">
                {safetyQuery.isPending ? "Safety-details laden" : `${criticalSafetyCount} critical / ${highSafetyCount} high`}
              </p>
            </CardContent>
          </Card>
        </Link>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[minmax(0,1fr)_340px] 2xl:grid-cols-[minmax(0,1fr)_440px]">
        <div className="min-w-0 space-y-6">
          <Card>
            <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
                <Cpu className="w-4 h-4 text-blue-500" /> Live Systeem Belasting
              </CardTitle>
              <div className="flex gap-1 rounded-lg border border-slate-800 bg-slate-950 p-1" role="group" aria-label="Tijdsvenster belastinggrafiek">
                {[5, 15, 30].map(minutes => <button key={minutes} type="button" onClick={() => setLoadWindowMinutes(minutes)} aria-pressed={loadWindowMinutes === minutes} className={cn("rounded px-2.5 py-1 text-xs outline-none focus-visible:ring-2 focus-visible:ring-blue-400", loadWindowMinutes === minutes ? "bg-slate-800 text-white" : "text-slate-500 hover:text-slate-200")}>{minutes} min</button>)}
              </div>
            </CardHeader>
            <CardContent className="w-full space-y-2">
              <div className="h-[300px] w-full 2xl:h-[340px]">
              {systemLoadChart.renderable ? (
              <SystemLoadSvgChart points={chartData} />
              ) : (
                <div className="flex h-full items-center justify-center rounded-lg border border-slate-800 bg-slate-950 text-sm text-slate-500">
                  Live statistieken worden opgehaald.
                </div>
              )}
              </div>
              <p className="mt-2 text-[10px] font-medium text-slate-500">{systemLoadChart.caption} Verversing elke 5 seconden.</p>
              <div className="flex flex-wrap gap-x-5 gap-y-1 text-[11px] text-slate-500">
                {statistics?.gpu?.devices.map(device => <span key={device.id} className="text-amber-200/70">{device.name}{device.temperatureC !== null ? ` · ${device.temperatureC.toLocaleString('nl-BE')} °C` : ''}{device.memoryUsedMiB !== null && device.memoryTotalMiB !== null ? ` · ${(device.memoryUsedMiB / 1024).toLocaleString('nl-BE', { maximumFractionDigits: 1 })} / ${(device.memoryTotalMiB / 1024).toLocaleString('nl-BE', { maximumFractionDigits: 1 })} GiB VRAM` : ''}</span>)}
                {!statistics?.gpu?.devices.length && <span>GPU-meting niet beschikbaar.</span>}
                {(statistics?.gpu?.devices.length ?? 0) > 1 && <span>GPU-lijn toont de hoogst belaste GPU.</span>}
                {Boolean(statistics?.gpu?.devices.length) && statistics?.gpu?.receivedAt && <span>GPU opgehaald om {formatSampleTime(Date.parse(statistics.gpu.receivedAt))}.</span>}
              </div>
            </CardContent>
          </Card>

          {openIncidents.length > 0 && (
          <Card className="bg-slate-900/50 border-slate-800">
            <CardHeader className="flex flex-row items-center justify-between">
              <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Recente Incidenten</CardTitle>
              <Link to="/incidents">
                <Button variant="ghost" size="sm" className="text-xs text-blue-400 hover:text-blue-300">Toon alles</Button>
              </Link>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                {openIncidents.map(incident => (
                  <div key={incident.id} className="flex items-start gap-4 p-4 rounded-lg bg-slate-950 border border-slate-800 group hover:border-slate-700 transition-colors">
                    <div className={cn(
                      "p-2 rounded-md",
                      incident.severity === 'high' ? "bg-rose-500/10 text-rose-500" : "bg-amber-500/10 text-amber-500"
                    )}>
                      <AlertTriangle className="w-5 h-5" />
                    </div>
                    <div className="flex-1">
                      <div className="flex items-center justify-between">
                        <h4 className="font-bold text-slate-200">{incident.title}</h4>
                        <span className="text-[10px] text-slate-500">{new Date(incident.detectedTime).toLocaleTimeString()}</span>
                      </div>
                      <p className="text-xs text-slate-400 mt-1">{incident.evidence.observed} (Expected: {incident.evidence.expected})</p>
                      <div className="flex flex-wrap gap-2 mt-3">
                        {incident.suggestedActions.map((action, idx) => (
                          <Button asChild key={idx} variant="outline" size="sm" className="h-7 border-slate-800 bg-slate-950 text-[10px] text-slate-300">
                            <Link to="/incidents">{action}</Link>
                          </Button>
                        ))}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
          )}
        </div>

        <div className="min-w-0 space-y-6">
          {audit.length > 0 && (
          <Link to="/audit" aria-label="Recente Activiteit openen in Audit Log" className={overviewCardLinkClass}>
          <Card className="bg-slate-900/50 border-slate-800 transition-colors hover:border-blue-500/40">
            <CardHeader>
              <CardTitle className="flex items-center justify-between gap-2 text-sm font-bold uppercase tracking-wider text-slate-400">Recente Activiteit <ArrowUpRight className="h-4 w-4 text-blue-400" aria-hidden="true" /></CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-6">
                {audit.slice(0, 5).map(event => (
                  <div key={event.id} className="relative pl-6 border-l border-slate-800 pb-1">
                    <div className={cn(
                      "absolute -left-1.5 top-0 w-3 h-3 rounded-full border-2 border-slate-950",
                      event.result === 'success' ? "bg-emerald-500" : "bg-rose-500"
                    )} />
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-[10px] font-bold text-slate-500 uppercase">{event.action}</span>
                      <span className="text-[9px] text-slate-600">{new Date(event.time).toLocaleTimeString()}</span>
                    </div>
                    <p className="text-xs text-slate-300">{event.user} via {event.source}</p>
                    <div className="flex items-center gap-2 mt-2">
                      <StatusChip status={event.result} className="scale-75 origin-left" />
                      <RiskBadge level={event.risk} />
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
          </Link>
          )}

          {unreadNotifications > 0 && (
          <Link to="/notifications">
            <Card className="bg-slate-900/50 border-slate-800 transition-colors hover:border-blue-500/40">
              <CardContent className="pt-6">
                <div className="flex items-center justify-between mb-2">
                  <p className="text-xs font-bold text-slate-500 uppercase tracking-wider">Notificaties</p>
                  <BellRing className={cn("w-4 h-4", notifications?.unreadCount ? "text-blue-400" : "text-slate-500")} />
                </div>
                <div className="flex items-baseline gap-2">
                  <h3 className="text-2xl font-bold text-white">{unreadNotifications}</h3>
                  <span className="text-[10px] text-blue-500 font-bold">ONBEKEKEN</span>
                </div>
                <p className="mt-3 text-[10px] text-slate-500">{notifications?.activeRulesCount ?? 0} actieve regels / {notifications?.suppressedCount ?? 0} suppressed</p>
              </CardContent>
            </Card>
          </Link>
          )}
        </div>
      </div>
    </div>
  );
};

export default Overview;
