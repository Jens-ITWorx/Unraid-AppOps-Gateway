import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { appopsClient } from "@/api/appopsClient";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { StatusChip } from "@/components/StatusChip";
import { RiskBadge } from "@/components/RiskBadge";
import { PolicyBadge } from "@/components/PolicyAction";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { MediaPipelineFlowDiagram } from "@/components/MediaPipelineFlowDiagram";
import { buildMediaDownloadTriage } from "@/lib/mediaDownloadTriage";
import { startMediaPipelinePageLoad } from "@/lib/mediaPipelinePageLoad";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { cn } from "@/lib/utils";
import {
  Activity,
  AlertTriangle,
  ClipboardList,
  Download,
  Film,
  History,
  Library,
  Lock,
  PlayCircle,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import {
  MediaPipelineActivity,
  MediaPipelineCheckResult,
  MediaPipelineDiagnosis,
  MediaPipelineDownloads,
  MediaPipelineFlow,
  MediaPipelineIssue,
  MediaPipelineLibrary,
  MediaPipelineRecommendations,
  MediaPipelineSummary,
  MediaPipelineSuggestedAction,
} from "@/types/appops";
import { formatOperatorError } from "@/lib/operatorError";

const statusToChip = (status?: string) => {
  if (status === 'connected' || status === 'healthy') return 'healthy';
  if (status === 'missing_config' || status === 'partial' || status === 'warning') return 'warning';
  if (status === 'critical' || status === 'error' || status === 'auth_failed' || status === 'unreachable') return 'critical';
  return 'unknown';
};

const severityClass = (severity?: string) => {
  if (severity === 'critical') return 'bg-rose-500/5 border-rose-500/20 text-rose-300';
  if (severity === 'warning') return 'bg-amber-500/5 border-amber-500/20 text-amber-300';
  return 'bg-blue-500/5 border-blue-500/20 text-blue-300';
};

const formatRate = (value?: number) => `${((value || 0) / 1024 / 1024).toFixed(1)} MB/s`;
const formatBandwidth = (value?: number) => `${Math.round((value || 0) / 1000)} Mbps`;
const formatDuration = (seconds?: number) => {
  const total = Math.max(0, Math.round(seconds || 0));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  return hours ? `${hours}h ${minutes}m` : `${minutes}m`;
};

const ActionLink = ({ action }: { action: MediaPipelineSuggestedAction }) => (
  <div className="flex items-center justify-between gap-3 rounded border border-slate-800 bg-slate-950 p-2">
    <div className="min-w-0">
      <p className="truncate text-xs font-bold text-slate-200">{action.label}</p>
      <p className="text-[10px] text-slate-500">{action.actionId} · {action.target}</p>
    </div>
    <div className="flex shrink-0 items-center gap-2">
      <PolicyBadge decision={action.policyDecision as never} />
      <RiskBadge level={action.risk} />
      {action.link && (
        <Link to={action.link}>
          <Button size="sm" variant="outline" className="h-7 bg-slate-950 border-slate-800 text-[10px]">Open</Button>
        </Link>
      )}
    </div>
  </div>
);

const MetricCard = ({ label, value, tone = 'default' }: { label: string; value: string | number; tone?: 'default' | 'warning' | 'critical' }) => (
  <div className={cn(
    "rounded-lg border p-3",
    tone === 'critical' ? "bg-rose-500/5 border-rose-500/20" : tone === 'warning' ? "bg-amber-500/5 border-amber-500/20" : "bg-slate-950 border-slate-800"
  )}>
    <p className={cn("text-[10px] uppercase font-bold mb-1", tone === 'critical' ? "text-rose-400" : tone === 'warning' ? "text-amber-400" : "text-slate-500")}>{label}</p>
    <p className="text-xl font-bold text-white">{value}</p>
  </div>
);

const MediaPipeline = () => {
  const [summary, setSummary] = useState<MediaPipelineSummary | null>(null);
  const [flow, setFlow] = useState<MediaPipelineFlow | null>(null);
  const [issues, setIssues] = useState<MediaPipelineIssue[]>([]);
  const [downloads, setDownloads] = useState<MediaPipelineDownloads | null>(null);
  const [library, setLibrary] = useState<MediaPipelineLibrary | null>(null);
  const [activity, setActivity] = useState<MediaPipelineActivity | null>(null);
  const [recommendations, setRecommendations] = useState<MediaPipelineRecommendations | null>(null);
  const [checkResult, setCheckResult] = useState<MediaPipelineCheckResult | null>(null);
  const [diagnosis, setDiagnosis] = useState<MediaPipelineDiagnosis | null>(null);
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadedAt, setLoadedAt] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loadWarning, setLoadWarning] = useState<string | null>(null);

  const load = useCallback(async (refreshSummary = false) => {
    if (refreshSummary) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError(null);
    setLoadWarning(null);
    try {
      const startedLoad = await startMediaPipelinePageLoad(appopsClient, refreshSummary);
      setSummary(startedLoad.summary);
      setLoadedAt(new Date().toLocaleTimeString());
      setLoading(false);

      const nextState = await startedLoad.details;
      setSummary(nextState.summary);
      setFlow(nextState.flow);
      setIssues(nextState.issues);
      setDownloads(nextState.downloads);
      setLibrary(nextState.library);
      setActivity(nextState.activity);
      setRecommendations(nextState.recommendations);
      setLoadWarning(nextState.warningMessage);
      setLoadedAt(new Date().toLocaleTimeString());
    } catch (loadError) {
      setError(formatOperatorError(loadError, "Media Pipeline kon niet geladen worden."));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const runCheck = async () => {
    setBusy(true);
    setError(null);
    try {
      const result = await appopsClient.checkMediaPipeline();
      setCheckResult(result);
      await load(true);
    } catch (checkError) {
      setError(formatOperatorError(checkError, "Pipeline check kon niet uitgevoerd worden."));
    } finally {
      setBusy(false);
    }
  };

  const runDiagnose = async () => {
    if (!query.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const result = await appopsClient.diagnoseMediaPipeline({ query: query.trim(), scope: 'all' });
      setDiagnosis(result);
    } catch (diagnoseError) {
      setError(formatOperatorError(diagnoseError, "Diagnose kon niet uitgevoerd worden."));
    } finally {
      setBusy(false);
    }
  };

  const downloadTriage = buildMediaDownloadTriage({
    stalledCount: downloads?.stalled.total ?? 0,
    activeCount: downloads?.active.total ?? 0,
    failedWidefrogJobs: downloads?.failedWidefrogJobs.failed ?? 0,
    warnings: downloads?.warnings ?? [],
  });

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("media_pipeline")} />
      </div>
    );
  }

  if (error && !summary) {
    return (
      <div className="space-y-6">
        <div className="app-page-header">
          <div>
            <p className="app-kicker mb-2 text-blue-400">Media delivery intelligence</p>
            <h2>Media Pipeline</h2>
            <p className="mt-1 text-sm text-slate-400">Connectorstatus, handoffs, downloads en library-evidence in een operationele flow.</p>
          </div>
        </div>
        <div className="signal-rail max-w-3xl rounded-md border border-rose-500/30 bg-rose-500/5 p-5 pl-6">
          <div className="flex items-center gap-2 text-rose-200">
            <AlertTriangle className="h-4 w-4" />
            <h3 className="font-display text-base font-semibold">Media Pipeline laden mislukt</h3>
          </div>
          <p className="mt-2 text-sm text-rose-100/75">{error}</p>
          <Button onClick={() => load()} variant="outline" className="mt-4 border-rose-500/30 bg-slate-950">
            <RefreshCw className="h-4 w-4" /> Opnieuw proberen
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Media delivery intelligence</p>
          <h2>Media Pipeline</h2>
          <p className="mt-1 text-sm text-slate-400">Sonarr, Prowlarr, Deluge, Radarr, Plex en Tautulli in een operationele flow.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button asChild variant="outline" className="bg-slate-950 border-slate-800">
            <Link to="/ai/remediation-planner"><ClipboardList className="mr-2 h-4 w-4" /> Remediation Planner</Link>
          </Button>
          <Button onClick={() => load(true)} disabled={busy || refreshing} variant="outline" className="bg-slate-950 border-slate-800">
            <RefreshCw className={cn("mr-2 h-4 w-4", refreshing && "animate-spin")} /> {refreshing ? 'Refreshing...' : 'Refresh'}
          </Button>
          <Button onClick={runCheck} disabled={busy} variant="outline" className="bg-slate-950 border-slate-800">
            <RefreshCw className="mr-2 h-4 w-4" /> {busy ? 'Bezig...' : 'Run Check'}
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
        <MetricCard label="Pipeline" value={summary?.status || 'unknown'} tone={summary?.status === 'healthy' ? 'default' : 'warning'} />
        <MetricCard label="Wanted" value={summary?.counts.wantedSeries ?? 0} />
        <MetricCard label="Stalled" value={summary?.counts.stalledDownloads ?? 0} tone={(summary?.counts.stalledDownloads || 0) > 0 ? 'warning' : 'default'} />
        <MetricCard label="Transcodes" value={summary?.counts.transcodes ?? 0} tone={(summary?.counts.transcodes || 0) >= 3 ? 'warning' : 'default'} />
        {loadedAt && <MetricCard label="Updated" value={loadedAt} />}
      </div>

      {checkResult && (
        <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3 text-xs text-emerald-300">
          Pipeline check voltooid. Job <span className="font-mono">{checkResult.jobId}</span> · Audit <span className="font-mono">{checkResult.auditId}</span>
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      {loadWarning && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-100">
          {loadWarning}
        </div>
      )}

      <Tabs defaultValue="overview" className="space-y-6">
        <TabsList className="bg-slate-950 border border-slate-800">
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="flow">Flow</TabsTrigger>
          <TabsTrigger value="issues">Issues</TabsTrigger>
          <TabsTrigger value="downloads">Downloads</TabsTrigger>
          <TabsTrigger value="library">Library</TabsTrigger>
          <TabsTrigger value="activity">Activity</TabsTrigger>
          <TabsTrigger value="recommendations">Recommendations</TabsTrigger>
          <TabsTrigger value="diagnose">Diagnose</TabsTrigger>
        </TabsList>

        <TabsContent value="overview" className="space-y-6">
          <Card className="bg-slate-900/50 border-slate-800">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Connector Status</CardTitle></CardHeader>
            <CardContent className="grid grid-cols-1 md:grid-cols-3 xl:grid-cols-6 gap-3">
              {Object.entries(summary?.connectors || {}).map(([id, connector]) => (
                <Link key={id} to={`/apps/${id}`} className="rounded-lg border border-slate-800 bg-slate-950 p-3 hover:border-blue-500/40 transition-colors">
                  <div className="mb-3 flex items-center justify-between">
                    <span className="text-xs font-bold capitalize text-slate-100">{id}</span>
                    <StatusChip status={statusToChip(connector.status)} />
                  </div>
                  <p className="text-[10px] uppercase text-slate-500">{connector.status}</p>
                </Link>
              ))}
            </CardContent>
          </Card>

          <div className="grid grid-cols-1 md:grid-cols-3 xl:grid-cols-5 gap-3">
            <MetricCard label="Active Downloads" value={summary?.counts.activeDownloads ?? 0} />
            <MetricCard label="Widefrog Failed" value={summary?.counts.failedWidefrogJobs ?? 0} tone={(summary?.counts.failedWidefrogJobs || 0) > 0 ? 'warning' : 'default'} />
            <MetricCard label="Plex Libraries" value={summary?.counts.plexLibraries ?? 0} />
            <MetricCard label="Active Streams" value={summary?.counts.activeStreams ?? 0} />
            <MetricCard label="Failing Indexers" value={summary?.counts.failingIndexers ?? 0} tone={(summary?.counts.failingIndexers || 0) > 0 ? 'warning' : 'default'} />
          </div>

          <Card className="bg-slate-900/50 border-slate-800">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Risk Reasons</CardTitle></CardHeader>
            <CardContent className="space-y-2">
              {(summary?.risk.reasons || []).map(reason => <p key={reason} className="text-xs text-slate-400">{reason}</p>)}
              {!summary?.risk.reasons.length && <p className="text-xs text-slate-500">Geen actieve pipeline-risico's.</p>}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="flow" className="space-y-6">
          <MediaPipelineFlowDiagram flow={flow} />
        </TabsContent>

        <TabsContent value="issues" className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          {issues.map(issue => <IssueCard key={issue.id} issue={issue} />)}
          {!issues.length && <p className="text-xs text-slate-500">Geen issues gedetecteerd.</p>}
        </TabsContent>

        <TabsContent value="downloads" className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <MetricCard label="Download" value={formatRate(downloads?.speedSummary.downloadRate)} />
            <MetricCard label="Upload" value={formatRate(downloads?.speedSummary.uploadRate)} />
            <MetricCard label="Stalled" value={downloads?.stalled.total ?? 0} tone={(downloads?.stalled.total || 0) > 0 ? 'warning' : 'default'} />
            <MetricCard label="Widefrog Failed" value={downloads?.failedWidefrogJobs.failed ?? 0} tone={(downloads?.failedWidefrogJobs.failed || 0) > 0 ? 'warning' : 'default'} />
          </div>
          <Card className={cn(
            "border",
            downloadTriage.tone === "critical" ? "border-rose-500/20 bg-rose-500/5" :
              downloadTriage.tone === "warning" ? "border-amber-500/20 bg-amber-500/5" :
                "border-emerald-500/20 bg-emerald-500/5",
          )}>
            <CardContent className="flex flex-col gap-4 p-4 lg:flex-row lg:items-start lg:justify-between">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <AlertTriangle className={cn(
                    "h-4 w-4",
                    downloadTriage.tone === "critical" ? "text-rose-300" :
                      downloadTriage.tone === "warning" ? "text-amber-300" :
                        "text-emerald-300",
                  )} />
                  <h3 className="text-sm font-bold text-slate-100">{downloadTriage.title}</h3>
                </div>
                <p className="mt-2 text-xs leading-5 text-slate-300">{downloadTriage.description}</p>
                <div className="mt-3 flex flex-wrap gap-2">
                  {downloadTriage.evidence.map(item => (
                    <span key={item} className="rounded border border-slate-800 bg-slate-950 px-2 py-1 text-[10px] text-slate-400">{item}</span>
                  ))}
                </div>
              </div>
              <div className="flex shrink-0 flex-wrap gap-2">
                {downloadTriage.links.map(link => (
                  <Button key={link.href} asChild size="sm" variant="outline" className="border-slate-700 bg-slate-950 text-slate-200">
                    <Link to={link.href}>{link.label}</Link>
                  </Button>
                ))}
              </div>
            </CardContent>
          </Card>
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-3 2xl:grid-cols-4">
            <DownloadList title="Active Downloads" items={downloads?.active.items || []} />
            <DownloadList title="Stalled Downloads" items={downloads?.stalled.items || []} warning />
            <DownloadList title="Paused Downloads" items={downloads?.paused.items || []} />
          </div>
          <ActionPanel actions={downloads?.suggestedActions || []} />
        </TabsContent>

        <TabsContent value="library" className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <MetricCard label="Libraries" value={library?.plexLibraries.total ?? 0} />
            <MetricCard label="Recent Media" value={library?.recentMedia.total ?? 0} />
            <MetricCard label="Active Streams" value={library?.activeSessions.total ?? 0} />
            <MetricCard label="Watch Time" value={formatDuration(library?.tautulliStats.totalDuration)} />
          </div>
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            <Card className="bg-slate-900/50 border-slate-800">
              <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Plex Libraries</CardTitle></CardHeader>
              <CardContent className="space-y-2">
                {(library?.plexLibraries.libraries || []).map(item => (
                  <div key={item.id} className="rounded border border-slate-800 bg-slate-950 p-3">
                    <p className="text-xs font-bold text-slate-100">{item.title}</p>
                    <p className="text-[10px] text-slate-500">{item.type} · {item.itemCount} items</p>
                  </div>
                ))}
              </CardContent>
            </Card>
            <Card className="bg-slate-900/50 border-slate-800">
              <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Recent Media</CardTitle></CardHeader>
              <CardContent className="space-y-2">
                {(library?.recentMedia.items || []).slice(0, 6).map((item, index) => (
                  <div key={`${item.title}-${index}`} className="rounded border border-slate-800 bg-slate-950 p-3">
                    <p className="text-xs font-bold text-slate-100">{item.title}</p>
                    <p className="text-[10px] text-slate-500">{item.library} · {item.type}</p>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
          <ActionPanel actions={library?.suggestedActions || []} />
        </TabsContent>

        <TabsContent value="activity" className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <MetricCard label="Tautulli Streams" value={activity?.streamSummary.activeStreams ?? 0} />
            <MetricCard label="Bandwidth" value={formatBandwidth(activity?.streamSummary.bandwidth)} />
            <MetricCard label="Transcodes" value={activity?.transcodeSummary.transcoding ?? 0} />
            <div className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-3">
              <div className="mb-1 flex items-center gap-2 text-[10px] font-bold uppercase text-amber-400"><Lock className="h-3 w-3" /> Privacy</div>
              <p className="text-xs text-slate-300">{activity?.privacy.voicePolicy}</p>
            </div>
          </div>
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            <Card className="bg-slate-900/50 border-slate-800">
              <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Active Streams</CardTitle></CardHeader>
              <CardContent className="space-y-2">
                {(activity?.tautulliActivity.sessions || []).map(session => (
                  <div key={session.sessionKey} className="rounded border border-slate-800 bg-slate-950 p-3">
                    <p className="text-xs font-bold text-slate-100">{session.title}</p>
                    <p className="text-[10px] text-slate-500">{session.user} · {session.player} · {session.ipAddress}</p>
                  </div>
                ))}
              </CardContent>
            </Card>
            <Card className="bg-slate-900/50 border-slate-800">
              <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Recent Watch History</CardTitle></CardHeader>
              <CardContent className="space-y-2">
                {(activity?.tautulliHistory.items || []).slice(0, 6).map(item => (
                  <div key={item.rowId} className="rounded border border-slate-800 bg-slate-950 p-3">
                    <p className="text-xs font-bold text-slate-100">{item.title}</p>
                    <p className="text-[10px] text-slate-500">{item.user} · {formatDuration(item.duration)}</p>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="recommendations" className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          {(recommendations?.recommendations || []).map(item => (
            <Card key={item.id} className={cn("border", severityClass(item.severity))}>
              <CardHeader><CardTitle className="text-sm font-bold">{item.title}</CardTitle></CardHeader>
              <CardContent className="space-y-3">
                <p className="text-xs text-slate-400">Confidence {Math.round(item.confidence * 100)}%</p>
                {item.evidence.map(evidence => <p key={evidence} className="text-[10px] text-slate-500">{evidence}</p>)}
                <ActionLink action={item.action} />
              </CardContent>
            </Card>
          ))}
        </TabsContent>

        <TabsContent value="diagnose" className="space-y-6">
          <Card className="bg-slate-900/50 border-slate-800">
            <CardContent className="p-4 space-y-4">
              <div className="flex gap-2">
                <Input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Waarom downloadt The Boys niet?" className="bg-slate-950 border-slate-800 text-slate-200" />
                <Button onClick={runDiagnose} disabled={busy || !query.trim()} variant="outline" className="bg-slate-950 border-slate-800">
                  <Search className="h-4 w-4" />
                </Button>
              </div>
              {diagnosis && (
                <div className="space-y-4">
                  <div className="rounded border border-slate-800 bg-slate-950 p-3">
                    <p className="mb-2 text-[10px] uppercase font-bold text-slate-500">Likely Causes</p>
                    {diagnosis.diagnosis.likelyCauses.map(cause => <p key={cause} className="text-xs text-slate-300">{cause}</p>)}
                  </div>
                  <div className="rounded border border-slate-800 bg-slate-950 p-3">
                    <p className="mb-2 text-[10px] uppercase font-bold text-slate-500">Evidence</p>
                    {diagnosis.diagnosis.evidence.map(evidence => <p key={evidence} className="text-xs text-slate-400">{evidence}</p>)}
                  </div>
                  <ActionPanel actions={diagnosis.diagnosis.suggestedActions} />
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
};

const IssueCard = ({ issue }: { issue: MediaPipelineIssue }) => (
  <Card className={cn("border", severityClass(issue.severity))}>
    <CardHeader>
      <CardTitle className="flex items-center justify-between gap-3 text-sm font-bold">
        <span>{issue.title}</span>
        {issue.severity === 'critical' ? <AlertTriangle className="h-4 w-4" /> : <ShieldCheck className="h-4 w-4" />}
      </CardTitle>
    </CardHeader>
    <CardContent className="space-y-3">
      <p className="text-xs text-slate-400">{issue.description}</p>
      <div className="flex flex-wrap gap-2">
        {issue.affectedConnectors.map(connector => <span key={connector} className="rounded bg-slate-950 px-2 py-1 text-[10px] uppercase text-slate-400">{connector}</span>)}
      </div>
      <div className="space-y-1">
        {issue.evidence.map(evidence => <p key={evidence} className="text-[10px] text-slate-500">{evidence}</p>)}
      </div>
      <ActionPanel actions={issue.suggestedActions} />
    </CardContent>
  </Card>
);

const ActionPanel = ({ actions }: { actions: MediaPipelineSuggestedAction[] }) => (
  <div className="space-y-2">
    {actions.map(action => <ActionLink key={`${action.actionId}-${action.target}-${action.label}`} action={action} />)}
  </div>
);

const DownloadList = ({ title, items, warning = false }: { title: string; items: unknown[]; warning?: boolean }) => (
  <Card className="bg-slate-900/50 border-slate-800">
    <CardHeader><CardTitle className={cn("text-sm font-bold uppercase tracking-wider", warning ? "text-amber-400" : "text-slate-400")}>{title}</CardTitle></CardHeader>
    <CardContent className="space-y-2">
      {items.map((raw, index) => {
        const item = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
        return (
        <div key={String(item.id || item.name || index)} className="rounded border border-slate-800 bg-slate-950 p-3">
          <p className="text-xs font-bold text-slate-100">{String(item.name || item.title || 'Download')}</p>
          <p className="text-[10px] text-slate-500">{String(item.state || item.status || 'unknown')} · {String(item.progress || 0)}%</p>
        </div>
        );
      })}
      {!items.length && <p className="text-xs text-slate-500">Geen items.</p>}
    </CardContent>
  </Card>
);

export default MediaPipeline;
