import { useEffect, useState } from "react";
import { useParams, Link } from "react-router-dom";
import { appopsClient } from "@/api/appopsClient";
import { App, Container, AuditEvent, Playbook, PolicyRule, Connector, ActionResult, DelugeDownloadSummary, DelugeHealth, DelugeSessionStatus, DelugeSpeedStatus, DelugeTorrentItem, DelugeTorrentStatus, NpmAccessLists, NpmCertificates, NpmExposureSummary, NpmHealth, NpmProxyHosts, NpmSecurityWarnings, PlexHealth, PlexLibraryStatus, PlexRecentMedia, PlexServerStatus, PlexSessionStatus, PlexStreamSummary, PreflightPreview, ProwlarrApplicationStatus, ProwlarrHealth, ProwlarrIndexerHealth, ProwlarrIndexerStatus, ProwlarrSearchTest, ProwlarrSyncStatus, RadarrHealth, RadarrMovieResult, RadarrQueueSummary, RadarrSearchResponse, RadarrWantedSummary, SonarrHealth, SonarrQueueSummary, SonarrSearchResponse, SonarrSeriesResult, SonarrWantedSummary, TautulliActivity, TautulliHealth, TautulliHistory, TautulliLibraries, TautulliPlexInfo, TautulliRecentlyAdded, TautulliStatus, TautulliStreamSummary, TautulliUsers, TautulliWatchStats, WidefrogActivity, WidefrogDownloadStatus, WidefrogFailedJobs, WidefrogHealth, WidefrogQueueSummary } from "@/types/appops";
import type { AuthentikApplication, AuthentikAuthCoverage, AuthentikCollection, AuthentikEvent, AuthentikFlowsSummary, AuthentikHealth, AuthentikOAuth2Provider, AuthentikOutpost, AuthentikOutpostHealth, AuthentikPoliciesSummary, AuthentikProvider, AuthentikProxyProvider, AuthentikSecurityWarnings, AuthentikSystemStatus } from "@/types/appops";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { StatusChip } from "@/components/StatusChip";
import { ConnectorActionResultNotice } from "@/components/ConnectorActionResultNotice";
import { AppMetadataEditor } from "@/components/AppMetadataEditor";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { AppDetailActionPanel } from "@/components/AppDetailActionPanel";
import { RiskBadge } from "@/components/RiskBadge";
import { cn } from "@/lib/utils";
import { buildAppReviewClosure } from "@/lib/appReviewClosure";
import { getAppExternalUrl } from "@/lib/appDetailActions";
import { buildActionResultFeedback } from "@/lib/actionResultStatus";
import { buildConnectorConfigLink } from "@/lib/connectorConfigLink";
import { connectorPanelStatus } from "@/lib/connectorPanelStatus";
import { buildContainerLogExportText, safeContainerLogFilename } from "@/lib/containerLogExport";
import { buildNpmAppDetailLoadState } from "@/lib/npmAppDetailLoadState";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { ActionButton, ActionImpactDrawer, PolicyBadge } from "@/components/PolicyAction";
import { 
  ChevronLeft, Box, Terminal, Shield,
  History, ExternalLink, RotateCcw, 
  AlertTriangle, Search, Lock, Unplug,
  FileText, ListChecks, ShieldCheck, Cpu, HardDrive,
  Settings, Info, RefreshCw, Download
} from "lucide-react";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { showError, showSuccess } from "@/utils/toast";
import { formatOperatorError } from "@/lib/operatorError";
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';

const metricPercent = (value: string | undefined): number => {
  if (!value) return 0;
  const parsed = Number.parseFloat(value.replace("%", "").trim());
  return Number.isFinite(parsed) ? Math.max(0, Math.min(100, parsed)) : 0;
};

const AppDetail = () => {
  const { appId } = useParams<{ appId: string }>();
  const [app, setApp] = useState<App | null>(null);
  const [containers, setContainers] = useState<Container[]>([]);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [policies, setPolicies] = useState<PolicyRule[]>([]);
  const [connectors, setConnectors] = useState<Connector[]>([]);
  const [sonarrHealth, setSonarrHealth] = useState<SonarrHealth | null>(null);
  const [sonarrQueue, setSonarrQueue] = useState<SonarrQueueSummary | null>(null);
  const [sonarrWanted, setSonarrWanted] = useState<SonarrWantedSummary | null>(null);
  const [sonarrSearch, setSonarrSearch] = useState("");
  const [sonarrResults, setSonarrResults] = useState<SonarrSeriesResult[]>([]);
  const [selectedSeries, setSelectedSeries] = useState<SonarrSeriesResult | null>(null);
  const [sonarrRootFolder, setSonarrRootFolder] = useState("");
  const [sonarrQualityProfile, setSonarrQualityProfile] = useState("1");
  const [sonarrMonitored, setSonarrMonitored] = useState(true);
  const [sonarrSearchOnAdd, setSonarrSearchOnAdd] = useState(true);
  const [sonarrPreflight, setSonarrPreflight] = useState<PreflightPreview | null>(null);
  const [sonarrActionResult, setSonarrActionResult] = useState<ActionResult | null>(null);
  const [sonarrBusy, setSonarrBusy] = useState(false);
  const [radarrHealth, setRadarrHealth] = useState<RadarrHealth | null>(null);
  const [radarrQueue, setRadarrQueue] = useState<RadarrQueueSummary | null>(null);
  const [radarrWanted, setRadarrWanted] = useState<RadarrWantedSummary | null>(null);
  const [radarrSearch, setRadarrSearch] = useState("");
  const [radarrResults, setRadarrResults] = useState<RadarrMovieResult[]>([]);
  const [selectedMovie, setSelectedMovie] = useState<RadarrMovieResult | null>(null);
  const [radarrRootFolder, setRadarrRootFolder] = useState("");
  const [radarrQualityProfile, setRadarrQualityProfile] = useState("1");
  const [radarrMinimumAvailability, setRadarrMinimumAvailability] = useState("released");
  const [radarrMonitored, setRadarrMonitored] = useState(true);
  const [radarrSearchOnAdd, setRadarrSearchOnAdd] = useState(true);
  const [radarrPreflight, setRadarrPreflight] = useState<PreflightPreview | null>(null);
  const [radarrActionResult, setRadarrActionResult] = useState<ActionResult | null>(null);
  const [radarrBusy, setRadarrBusy] = useState(false);
  const [widefrogHealth, setWidefrogHealth] = useState<WidefrogHealth | null>(null);
  const [widefrogQueue, setWidefrogQueue] = useState<WidefrogQueueSummary | null>(null);
  const [widefrogFailed, setWidefrogFailed] = useState<WidefrogFailedJobs | null>(null);
  const [widefrogActivity, setWidefrogActivity] = useState<WidefrogActivity | null>(null);
  const [widefrogDownloadStatus, setWidefrogDownloadStatus] = useState<WidefrogDownloadStatus | null>(null);
  const [widefrogRetryPreflight, setWidefrogRetryPreflight] = useState<PreflightPreview | null>(null);
  const [widefrogScanPreflight, setWidefrogScanPreflight] = useState<PreflightPreview | null>(null);
  const [widefrogActionResult, setWidefrogActionResult] = useState<ActionResult | null>(null);
  const [widefrogBusy, setWidefrogBusy] = useState(false);
  const [prowlarrHealth, setProwlarrHealth] = useState<ProwlarrHealth | null>(null);
  const [prowlarrIndexers, setProwlarrIndexers] = useState<ProwlarrIndexerStatus | null>(null);
  const [prowlarrApplications, setProwlarrApplications] = useState<ProwlarrApplicationStatus | null>(null);
  const [prowlarrIndexerHealth, setProwlarrIndexerHealth] = useState<ProwlarrIndexerHealth | null>(null);
  const [prowlarrSync, setProwlarrSync] = useState<ProwlarrSyncStatus | null>(null);
  const [prowlarrSearch, setProwlarrSearch] = useState("");
  const [prowlarrResults, setProwlarrResults] = useState<ProwlarrSearchTest["items"]>([]);
  const [prowlarrBusy, setProwlarrBusy] = useState(false);
  const [delugeHealth, setDelugeHealth] = useState<DelugeHealth | null>(null);
  const [delugeSession, setDelugeSession] = useState<DelugeSessionStatus | null>(null);
  const [delugeTorrents, setDelugeTorrents] = useState<DelugeTorrentStatus | null>(null);
  const [delugeActive, setDelugeActive] = useState<DelugeDownloadSummary | null>(null);
  const [delugeStalled, setDelugeStalled] = useState<DelugeDownloadSummary | null>(null);
  const [delugePaused, setDelugePaused] = useState<DelugeDownloadSummary | null>(null);
  const [delugeSpeeds, setDelugeSpeeds] = useState<DelugeSpeedStatus | null>(null);
  const [delugeFilter, setDelugeFilter] = useState("all");
  const [delugeSearch, setDelugeSearch] = useState("");
  const [delugeBusy, setDelugeBusy] = useState(false);
  const [delugeActionResult, setDelugeActionResult] = useState<ActionResult | null>(null);
  const [plexHealth, setPlexHealth] = useState<PlexHealth | null>(null);
  const [plexServer, setPlexServer] = useState<PlexServerStatus | null>(null);
  const [plexLibraries, setPlexLibraries] = useState<PlexLibraryStatus | null>(null);
  const [plexSessions, setPlexSessions] = useState<PlexSessionStatus | null>(null);
  const [plexRecent, setPlexRecent] = useState<PlexRecentMedia | null>(null);
  const [plexStreams, setPlexStreams] = useState<PlexStreamSummary | null>(null);
  const [plexBusy, setPlexBusy] = useState(false);
  const [plexActionResult, setPlexActionResult] = useState<ActionResult | null>(null);
  const [tautulliHealth, setTautulliHealth] = useState<TautulliHealth | null>(null);
  const [tautulliStatus, setTautulliStatus] = useState<TautulliStatus | null>(null);
  const [tautulliActivity, setTautulliActivity] = useState<TautulliActivity | null>(null);
  const [tautulliHistory, setTautulliHistory] = useState<TautulliHistory | null>(null);
  const [tautulliUsers, setTautulliUsers] = useState<TautulliUsers | null>(null);
  const [tautulliLibraries, setTautulliLibraries] = useState<TautulliLibraries | null>(null);
  const [tautulliRecent, setTautulliRecent] = useState<TautulliRecentlyAdded | null>(null);
  const [tautulliStats, setTautulliStats] = useState<TautulliWatchStats | null>(null);
  const [tautulliStreams, setTautulliStreams] = useState<TautulliStreamSummary | null>(null);
  const [tautulliPlexInfo, setTautulliPlexInfo] = useState<TautulliPlexInfo | null>(null);
  const [npmHealth, setNpmHealth] = useState<NpmHealth | null>(null);
  const [npmProxyHosts, setNpmProxyHosts] = useState<NpmProxyHosts | null>(null);
  const [npmCertificates, setNpmCertificates] = useState<NpmCertificates | null>(null);
  const [npmExpiring, setNpmExpiring] = useState<NpmCertificates | null>(null);
  const [npmAccessLists, setNpmAccessLists] = useState<NpmAccessLists | null>(null);
  const [npmExposure, setNpmExposure] = useState<NpmExposureSummary | null>(null);
  const [npmWarnings, setNpmWarnings] = useState<NpmSecurityWarnings | null>(null);
  const [npmLoadWarning, setNpmLoadWarning] = useState<string | null>(null);
  const [npmDetailsLoading, setNpmDetailsLoading] = useState(false);
  const [authentikHealth, setAuthentikHealth] = useState<AuthentikHealth | null>(null);
  const [authentikSystem, setAuthentikSystem] = useState<AuthentikSystemStatus | null>(null);
  const [authentikApplications, setAuthentikApplications] = useState<AuthentikCollection<AuthentikApplication> | null>(null);
  const [authentikProviders, setAuthentikProviders] = useState<AuthentikCollection<AuthentikProvider> | null>(null);
  const [authentikProxyProviders, setAuthentikProxyProviders] = useState<AuthentikCollection<AuthentikProxyProvider> | null>(null);
  const [authentikOAuth2Providers, setAuthentikOAuth2Providers] = useState<AuthentikCollection<AuthentikOAuth2Provider> | null>(null);
  const [authentikOutposts, setAuthentikOutposts] = useState<AuthentikCollection<AuthentikOutpost> | null>(null);
  const [authentikOutpostHealth, setAuthentikOutpostHealth] = useState<AuthentikOutpostHealth | null>(null);
  const [authentikFlows, setAuthentikFlows] = useState<AuthentikFlowsSummary | null>(null);
  const [authentikPolicies, setAuthentikPolicies] = useState<AuthentikPoliciesSummary | null>(null);
  const [authentikEvents, setAuthentikEvents] = useState<AuthentikCollection<AuthentikEvent> | null>(null);
  const [authentikCoverage, setAuthentikCoverage] = useState<AuthentikAuthCoverage | null>(null);
  const [authentikWarnings, setAuthentikWarnings] = useState<AuthentikSecurityWarnings | null>(null);
  const [lifecycleBusy, setLifecycleBusy] = useState(false);
  const [discoveryBusy, setDiscoveryBusy] = useState(false);
  const [appLogs, setAppLogs] = useState<string[]>([]);
  const [appLogsStatus, setAppLogsStatus] = useState("unknown");
  const [appLogsError, setAppLogsError] = useState<string | null>(null);
  const [appLogsLoading, setAppLogsLoading] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    let mounted = true;
    const fetchData = async () => {
      if (!appId) return;
      setLoading(true);
      setLoadError(null);
      setNpmLoadWarning(null);
      setNpmDetailsLoading(appId === 'nginx_proxy_manager' || appId === 'npm' || appId === 'nginxproxymanager');
      try {
        const [a, c, au, pb, pol, conn] = await Promise.all([
          appopsClient.getApp(appId),
          appopsClient.getContainers(),
          appopsClient.getAuditLogs(200),
          appopsClient.getPlaybooks(),
          appopsClient.getPolicies(),
          appopsClient.getConnectors()
        ]);
        if (!mounted) return;
        setApp(a || null);
        const liveById = new Map(c.map(container => [container.id, container]));
        if (a?.discovery) {
          const liveContainer = liveById.get(a.discovery.containerId);
          setContainers([{
            id: a.discovery.containerId,
            name: a.discovery.name,
            appId: a.id,
            state: a.discovery.state === 'running' ? 'running' : a.discovery.state === 'exited' ? 'exited' : 'paused',
            health: a.discovery.status === 'running' ? 'healthy' : 'warning',
            image: a.discovery.image,
            ports: a.discovery.ports.map(String),
            cpu: 'n/a',
            ram: 'n/a',
            restartCount: 0,
            criticality: a.discovery.suggestedCriticality,
            voiceEnabled: false,
            protected: a.discovery.protected,
            appType: a.discovery.suggestedAppType,
            connectorType: a.discovery.connectorType || a.discovery.suggestedConnector,
            policyProfile: a.discovery.policyProfile || a.discovery.suggestedPolicyProfile,
            importStatus: a.discovery.importStatus,
            mounts: a.discovery.mounts,
            networks: a.discovery.networks,
            labels: a.discovery.labels,
            portainerUrl: liveContainer?.portainerUrl,
          }]);
        } else {
          setContainers(c.filter(container => container.appId === appId));
        }
        setAudit(au.filter(event => event.target === appId));
        setPlaybooks(pb.filter(p => p.requiredConnectors.includes('Portainer') || p.name.toLowerCase().includes(appId)));
        setPolicies(pol.filter(p => p.target === appId));
        setConnectors(conn);
        setLoading(false);
        if (appId === 'sonarr') {
          const [health, queue, wanted, preflight] = await Promise.all([
            appopsClient.getSonarrHealth(),
            appopsClient.getSonarrQueue(),
            appopsClient.getSonarrWanted(),
            appopsClient.previewAction('sonarr.add_series', 'sonarr'),
          ]);
          if (!mounted) return;
          setSonarrHealth(health);
          setSonarrQueue(queue);
          setSonarrWanted(wanted);
          setSonarrPreflight(preflight);
        }
        if (appId === 'radarr') {
          const [health, queue, wanted, preflight] = await Promise.all([
            appopsClient.getRadarrHealth(),
            appopsClient.getRadarrQueue(),
            appopsClient.getRadarrWanted(),
            appopsClient.previewAction('radarr.add_movie', 'radarr'),
          ]);
          if (!mounted) return;
          setRadarrHealth(health);
          setRadarrQueue(queue);
          setRadarrWanted(wanted);
          setRadarrPreflight(preflight);
        }
        if (appId === 'widefrog') {
          const [health, queue, failed, activity, downloads, retryPreflight, scanPreflight] = await Promise.all([
            appopsClient.getWidefrogHealth(),
            appopsClient.getWidefrogQueue(),
            appopsClient.getWidefrogFailedJobs(),
            appopsClient.getWidefrogActivity(),
            appopsClient.getWidefrogDownloadStatus(),
            appopsClient.previewAction('widefrog.retry_failed', 'widefrog'),
            appopsClient.previewAction('widefrog.scan_library', 'widefrog'),
          ]);
          if (!mounted) return;
          setWidefrogHealth(health);
          setWidefrogQueue(queue);
          setWidefrogFailed(failed);
          setWidefrogActivity(activity);
          setWidefrogDownloadStatus(downloads);
          setWidefrogRetryPreflight(retryPreflight);
          setWidefrogScanPreflight(scanPreflight);
        }
        if (appId === 'prowlarr') {
          const [health, indexers, applications, indexerHealth, sync] = await Promise.all([
            appopsClient.getProwlarrHealth(),
            appopsClient.getProwlarrIndexers(),
            appopsClient.getProwlarrApplications(),
            appopsClient.getProwlarrIndexerHealth(),
            appopsClient.getProwlarrSyncStatus(),
          ]);
          if (!mounted) return;
          setProwlarrHealth(health);
          setProwlarrIndexers(indexers);
          setProwlarrApplications(applications);
          setProwlarrIndexerHealth(indexerHealth);
          setProwlarrSync(sync);
        }
        if (appId === 'deluge') {
          const [health, sessionSummary, torrentsSummary, activeSummary, stalledSummary, pausedSummary, speedSummary] = await Promise.all([
            appopsClient.getDelugeHealth(),
            appopsClient.getDelugeSession(),
            appopsClient.getDelugeTorrents(),
            appopsClient.getDelugeActive(),
            appopsClient.getDelugeStalled(),
            appopsClient.getDelugePaused(),
            appopsClient.getDelugeSpeeds(),
          ]);
          if (!mounted) return;
          setDelugeHealth(health);
          setDelugeSession(sessionSummary);
          setDelugeTorrents(torrentsSummary);
          setDelugeActive(activeSummary);
          setDelugeStalled(stalledSummary);
          setDelugePaused(pausedSummary);
          setDelugeSpeeds(speedSummary);
        }
        if (appId === 'plex') {
          const [health, server, libraries, sessions, recent, streams] = await Promise.all([
            appopsClient.getPlexHealth(),
            appopsClient.getPlexServer(),
            appopsClient.getPlexLibraries(),
            appopsClient.getPlexSessions(),
            appopsClient.getPlexRecent(),
            appopsClient.getPlexStreams(),
          ]);
          if (!mounted) return;
          setPlexHealth(health);
          setPlexServer(server);
          setPlexLibraries(libraries);
          setPlexSessions(sessions);
          setPlexRecent(recent);
          setPlexStreams(streams);
        }
        if (appId === 'tautulli') {
          const [health, status, activity, history, users, libraries, recent, stats, streams, plexInfo] = await Promise.all([
            appopsClient.getTautulliHealth(),
            appopsClient.getTautulliStatus(),
            appopsClient.getTautulliActivity(),
            appopsClient.getTautulliHistory(),
            appopsClient.getTautulliUsers(),
            appopsClient.getTautulliLibraries(),
            appopsClient.getTautulliRecentlyAdded(),
            appopsClient.getTautulliWatchStats(),
            appopsClient.getTautulliStreams(),
            appopsClient.getTautulliPlexInfo(),
          ]);
          if (!mounted) return;
          setTautulliHealth(health);
          setTautulliStatus(status);
          setTautulliActivity(activity);
          setTautulliHistory(history);
          setTautulliUsers(users);
          setTautulliLibraries(libraries);
          setTautulliRecent(recent);
          setTautulliStats(stats);
          setTautulliStreams(streams);
          setTautulliPlexInfo(plexInfo);
        }
        if (appId === 'nginx_proxy_manager' || appId === 'npm' || appId === 'nginxproxymanager') {
          const [healthResult, hostsResult, certificatesResult, expiringResult, accessListsResult, exposureResult, warningsResult] = await Promise.allSettled([
            appopsClient.getNpmHealth(),
            appopsClient.getNpmProxyHosts(),
            appopsClient.getNpmCertificates(),
            appopsClient.getNpmExpiringCertificates(),
            appopsClient.getNpmAccessLists(),
            appopsClient.getNpmExposureSummary(),
            appopsClient.getNpmSecurityWarnings(),
          ]);
          if (!mounted) return;
          const npmState = buildNpmAppDetailLoadState({
            healthResult,
            hostsResult,
            certificatesResult,
            expiringResult,
            accessListsResult,
            exposureResult,
            warningsResult,
          });
          setNpmHealth(npmState.health);
          setNpmProxyHosts(npmState.proxyHosts);
          setNpmCertificates(npmState.certificates);
          setNpmExpiring(npmState.expiring);
          setNpmAccessLists(npmState.accessLists);
          setNpmExposure(npmState.exposure);
          setNpmWarnings(npmState.warnings);
          setNpmLoadWarning(npmState.warningMessage);
          setNpmDetailsLoading(false);
        }
        if (appId === 'authentik') {
          const [health, system, applications, providers, proxyProviders, oauth2Providers, outposts, outpostHealth, flows, policiesSummary, events, coverage, warnings] = await Promise.all([
            appopsClient.getAuthentikHealth(),
            appopsClient.getAuthentikSystem(),
            appopsClient.getAuthentikApplications(),
            appopsClient.getAuthentikProviders(),
            appopsClient.getAuthentikProxyProviders(),
            appopsClient.getAuthentikOAuth2Providers(),
            appopsClient.getAuthentikOutposts(),
            appopsClient.getAuthentikOutpostHealth(),
            appopsClient.getAuthentikFlows(),
            appopsClient.getAuthentikPolicies(),
            appopsClient.getAuthentikEvents(),
            appopsClient.getAuthentikAuthCoverage(),
            appopsClient.getAuthentikSecurityWarnings(),
          ]);
          if (!mounted) return;
          setAuthentikHealth(health);
          setAuthentikSystem(system);
          setAuthentikApplications(applications);
          setAuthentikProviders(providers);
          setAuthentikProxyProviders(proxyProviders);
          setAuthentikOAuth2Providers(oauth2Providers);
          setAuthentikOutposts(outposts);
          setAuthentikOutpostHealth(outpostHealth);
          setAuthentikFlows(flows);
          setAuthentikPolicies(policiesSummary);
          setAuthentikEvents(events);
          setAuthentikCoverage(coverage);
          setAuthentikWarnings(warnings);
        }
      } catch (error) {
        if (mounted) {
          setLoadError(formatOperatorError(error, "App detail laden deels mislukt."));
          setNpmDetailsLoading(false);
        }
      } finally {
        if (mounted) setLoading(false);
      }
    };
    void fetchData();
    return () => {
      mounted = false;
    };
  }, [appId]);

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("app_detail")} />
      </div>
    );
  }
  if (!app && loadError) {
    return (
      <div className="space-y-6 p-8">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white">App detail laden mislukt</h2>
          <p className="mt-1 text-slate-400">De appdetailroute kon geen bruikbare basisdata ophalen.</p>
        </div>
        <Card className="border-rose-500/25 bg-rose-500/5">
          <CardContent className="flex flex-col gap-4 p-5 md:flex-row md:items-center md:justify-between">
            <div className="flex gap-3">
              <AlertTriangle className="mt-0.5 h-5 w-5 text-rose-400" />
              <div>
                <h3 className="text-sm font-bold text-rose-100">Backend detail-call mislukt</h3>
                <p className="mt-1 text-sm text-rose-100/80">{loadError}</p>
              </div>
            </div>
            <Button onClick={() => window.location.reload()} variant="outline" className="border-rose-500/30 bg-slate-950 text-rose-100">
              <RefreshCw className="mr-2 h-4 w-4" /> Opnieuw proberen
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }
  if (!app) return <div className="p-8 text-white">App niet gevonden.</div>;

  const appConnector = connectors.find(c => c.name.toLowerCase() === app.name.toLowerCase()) || connectors.find(c => c.name === 'Portainer');
  const externalUrl = getAppExternalUrl(app);
  const reviewClosure = buildAppReviewClosure(app);
  const primaryContainer = containers[0];
  const resourceChartData = containers
    .filter(container => container.cpu !== 'n/a' || container.ram !== 'n/a')
    .map(container => ({
      name: container.name,
      cpu: metricPercent(container.cpu),
      ram: metricPercent(container.ram),
    }));
  const widefrogConnectorStatus = connectorPanelStatus(widefrogHealth?.status);
  const isWidefrogUnavailable = (status?: string) => status === 'unavailable' || status === 'unsupported';
  const widefrogItemLabel = (item: Record<string, unknown>, fallback: string) =>
    String(item.title || item.name || item.job || item.id || fallback);
  const prowlarrConnectorStatus = connectorPanelStatus(prowlarrHealth?.status);
  const isProwlarrUnavailable = (status?: string) => ['missing_config', 'unavailable', 'unreachable', 'error'].includes(status || '');
  const delugeConnectorStatus = connectorPanelStatus(delugeHealth?.status);
  const plexConnectorStatus = connectorPanelStatus(plexHealth?.status);
  const tautulliConnectorStatus = connectorPanelStatus(tautulliHealth?.status);
  const npmConnectorStatus = connectorPanelStatus(npmHealth?.status);
  const npmProxyHostItems = npmProxyHosts?.items ?? [];
  const npmCertificateItems = npmCertificates?.items ?? [];
  const npmAccessListItems = npmAccessLists?.items ?? [];
  const npmWarningItems = npmWarnings?.items ?? [];
  const authentikConnectorStatus = connectorPanelStatus(authentikHealth?.status);
  const formatRate = (value?: number) => `${((value || 0) / 1024 / 1024).toFixed(1)} MB/s`;
  const formatPlexBandwidth = (value?: number) => `${Math.round((value || 0) / 1000)} Mbps`;

  const loadAppContainerLogs = async () => {
    if (!primaryContainer) return;
    setAppLogsLoading(true);
    setAppLogsError(null);
    try {
      const response = await appopsClient.getContainerLogs(primaryContainer.id || primaryContainer.name);
      setAppLogs(response.logs || []);
      setAppLogsStatus(response.status || 'unknown');
      setAppLogsError(response.reason || null);
    } catch (logsError) {
      setAppLogsError(formatOperatorError(logsError, "Logs laden mislukt."));
    } finally {
      setAppLogsLoading(false);
    }
  };

  const downloadAppContainerLogs = () => {
    if (!primaryContainer || appLogs.length === 0) return;
    const text = buildContainerLogExportText({
      containerName: primaryContainer.name,
      containerId: primaryContainer.id,
      status: appLogsStatus,
      logs: appLogs,
    });
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = safeContainerLogFilename(primaryContainer.name);
    anchor.click();
    URL.revokeObjectURL(url);
    showSuccess(`Logs voor ${primaryContainer.name} gedownload. Secrets blijven geredigeerd.`);
  };
  const formatTautulliBandwidth = (value?: number) => `${Math.round((value || 0) / 1000)} Mbps`;
  const formatDuration = (seconds?: number) => {
    const total = Math.max(0, Math.round(seconds || 0));
    const hours = Math.floor(total / 3600);
    const minutes = Math.floor((total % 3600) / 60);
    return hours ? `${hours}h ${minutes}m` : `${minutes}m`;
  };
  const formatMaybeDate = (value?: string | number | null) => {
    if (!value) return 'n/a';
    const date = typeof value === 'number' && value < 100000000000 ? new Date(value * 1000) : new Date(value);
    return Number.isNaN(date.getTime()) ? 'n/a' : date.toLocaleDateString();
  };
  const safeMachineId = (plexServer?.machineIdentifier || plexHealth?.machineIdentifier || '').slice(0, 8);
  const visibleDelugeTorrents = (delugeTorrents?.items || []).filter(item => {
    const queryMatch = !delugeSearch.trim() || item.name.toLowerCase().includes(delugeSearch.toLowerCase());
    if (!queryMatch) return false;
    if (delugeFilter === 'active') return item.active;
    if (delugeFilter === 'stalled') return item.stalled;
    if (delugeFilter === 'paused') return item.paused;
    if (delugeFilter === 'completed') return item.isFinished;
    if (delugeFilter === 'error') return item.state.toLowerCase() === 'error';
    return true;
  });
  const sonarrAddDisabledReason = sonarrBusy
    ? "Sonarr actie wordt verwerkt."
    : sonarrHealth?.status === 'missing_config'
      ? "Configureer en test Sonarr eerst voordat je een serie toevoegt."
      : !selectedSeries
        ? "Selecteer eerst een zoekresultaat om Add Series te activeren."
        : null;
  const radarrAddDisabledReason = radarrBusy
    ? "Radarr actie wordt verwerkt."
    : radarrHealth?.status === 'missing_config'
      ? "Configureer en test Radarr eerst voordat je een film toevoegt."
      : !selectedMovie
        ? "Selecteer eerst een zoekresultaat om Add Movie te activeren."
        : null;
  const setupChecklist = app.id === 'radarr'
    ? [
        "Confirm Radarr URL",
        "Test connector",
        "Configure RADARR_API_KEY",
        "Configure root folder default",
        "Configure quality profile default",
        "Configure minimum availability default",
        "Review add_movie policy",
      ]
    : app.id === 'prowlarr'
      ? [
          "Confirm Prowlarr URL",
          "Configure PROWLARR_API_KEY",
          "Test connector",
          "Review search-test policy",
          "Review Sonarr/Radarr app sync",
          "Bind connector",
        ]
    : app.id === 'deluge'
      ? [
          "Confirm Deluge URL",
          "Configure DELUGE_PASSWORD",
          "Test connector",
          "Review pause/resume policies",
          "Bind connector",
        ]
    : app.id === 'plex'
      ? [
          "Confirm Plex URL",
          "Configure PLEX_TOKEN",
          "Test connector",
          "Review scan policies",
          "Bind connector",
        ]
    : app.id === 'tautulli'
      ? [
          "Confirm Tautulli URL",
          "Configure TAUTULLI_API_KEY",
          "Test connector",
          "Review privacy policies",
          "Bind connector",
        ]
    : app.id === 'nginx_proxy_manager' || app.id === 'npm' || app.id === 'nginxproxymanager'
      ? [
          "Confirm NPM URL",
          "Configure NPM_IDENTITY",
          "Configure NPM_SECRET",
          "Test connector",
          "Review exposure policies",
          "Bind connector",
        ]
    : [
        "Confirm app type",
        "Assign category",
        "Assign criticality",
        "Add connector secret if applicable",
        "Create healthcheck",
        "Review policies",
        "Enable actions explicitly",
      ];

  const searchSonarr = async () => {
    if (!sonarrSearch.trim()) return;
    setSonarrBusy(true);
    const response: SonarrSearchResponse = await appopsClient.searchSonarrSeries(sonarrSearch.trim());
    setSonarrBusy(false);
    if (!response.success) {
      showError(response.message || "Sonarr zoeken mislukt.");
      setSonarrResults([]);
      return;
    }
    setSonarrResults(response.items);
  };

  const addSelectedSonarrSeries = async () => {
    if (!selectedSeries) {
      showError("Selecteer eerst een serie.");
      return;
    }
    setSonarrBusy(true);
    const result = await appopsClient.addSonarrSeries({
      title: selectedSeries.title,
      tvdbId: selectedSeries.tvdbId,
      rootFolderPath: sonarrRootFolder || undefined,
      qualityProfileId: Number(sonarrQualityProfile) || undefined,
      monitored: sonarrMonitored,
      seasonFolder: true,
      searchForMissingEpisodes: sonarrSearchOnAdd,
      source: 'manual',
    });
    setSonarrActionResult(result);
    setSonarrBusy(false);
    showActionFeedback(result, "Serie toegevoegd aan Sonarr.", "Sonarr approval aangevraagd.", "Sonarr actie mislukt.");
  };

  const searchRadarr = async () => {
    if (!radarrSearch.trim()) return;
    setRadarrBusy(true);
    const response: RadarrSearchResponse = await appopsClient.searchRadarrMovie(radarrSearch.trim());
    setRadarrBusy(false);
    if (!response.success) {
      showError(response.message || "Radarr zoeken mislukt.");
      setRadarrResults([]);
      return;
    }
    setRadarrResults(response.items);
  };

  const addSelectedRadarrMovie = async () => {
    if (!selectedMovie) {
      showError("Selecteer eerst een film.");
      return;
    }
    setRadarrBusy(true);
    const result = await appopsClient.addRadarrMovie({
      title: selectedMovie.title,
      tmdbId: selectedMovie.tmdbId,
      rootFolderPath: radarrRootFolder || undefined,
      qualityProfileId: Number(radarrQualityProfile) || undefined,
      monitored: radarrMonitored,
      minimumAvailability: radarrMinimumAvailability || 'released',
      searchForMovie: radarrSearchOnAdd,
      source: 'manual',
    });
    setRadarrActionResult(result);
    setRadarrBusy(false);
    showActionFeedback(result, "Film toegevoegd aan Radarr.", "Radarr approval aangevraagd.", "Radarr actie mislukt.");
  };

  const retryWidefrogFailed = async () => {
    setWidefrogBusy(true);
    const result = await appopsClient.retryWidefrogFailed();
    setWidefrogActionResult(result);
    setWidefrogBusy(false);
    showActionFeedback(result, "Widefrog retry gestart.", "Widefrog retry-approval aangevraagd.", "Widefrog retry mislukt.");
  };

  const scanWidefrogLibrary = async () => {
    setWidefrogBusy(true);
    const result = await appopsClient.scanWidefrogLibrary();
    setWidefrogActionResult(result);
    setWidefrogBusy(false);
    showActionFeedback(result, "Widefrog scan gestart.", "Widefrog scan-approval aangevraagd.", "Widefrog scan mislukt.");
  };

  const runProwlarrSearchTest = async () => {
    if (!prowlarrSearch.trim()) return;
    setProwlarrBusy(true);
    const response = await appopsClient.searchProwlarr(prowlarrSearch.trim());
    setProwlarrBusy(false);
    if (!response.success) {
      showError(response.message || "Prowlarr search-test mislukt.");
      setProwlarrResults([]);
      return;
    }
    setProwlarrResults(response.items);
    showSuccess(response.message || "Prowlarr search-test uitgevoerd.");
  };

  const showActionFeedback = (result: ActionResult, successMessage: string, approvalMessage: string, failureMessage: string) => {
    const feedback = buildActionResultFeedback(result, {
      success: successMessage,
      approval: approvalMessage,
      failure: failureMessage,
    });
    if (feedback.tone === "error") {
      showError(feedback.message);
      return;
    }
    showSuccess(feedback.message);
  };

  const runDelugeAction = async (kind: 'pause' | 'resume' | 'pause_all' | 'resume_all', torrent?: DelugeTorrentItem) => {
    if ((kind === 'pause' || kind === 'resume') && !torrent?.id) {
      showError("Selecteer een geldige Deluge torrent.");
      return;
    }
    setDelugeBusy(true);
    try {
      const result = kind === 'pause'
        ? await appopsClient.pauseDelugeTorrent(torrent.id)
        : kind === 'resume'
          ? await appopsClient.resumeDelugeTorrent(torrent.id)
          : kind === 'pause_all'
            ? await appopsClient.pauseAllDeluge()
            : await appopsClient.resumeAllDeluge();
      setDelugeActionResult(result);
      showActionFeedback(
        result,
        "Deluge actie uitgevoerd.",
        "Deluge approval aangevraagd.",
        "Deluge actie vereist aandacht."
      );
    } catch (error) {
      showError(formatOperatorError(error, "Deluge actie mislukt."));
    } finally {
      setDelugeBusy(false);
    }
  };

  const runPlexScan = async (libraryId?: string) => {
    setPlexBusy(true);
    try {
      const result = libraryId ? await appopsClient.scanPlexLibrary(libraryId) : await appopsClient.scanAllPlex();
      setPlexActionResult(result);
      showActionFeedback(
        result,
        "Plex scan gestart.",
        "Plex scan-approval aangevraagd.",
        "Plex scan vereist aandacht."
      );
    } catch (error) {
      showError(formatOperatorError(error, "Plex scan mislukt."));
    } finally {
      setPlexBusy(false);
    }
  };

  const restartCurrentApp = async () => {
    if (!app?.id || lifecycleBusy) return;
    setLifecycleBusy(true);
    try {
      const result = await appopsClient.restartContainer(app.id);
      showActionFeedback(result, `${app.name} restart gestart.`, `${app.name} restart-approval aangevraagd.`, `${app.name} restart vereist aandacht.`);
    } catch (error) {
      showError(formatOperatorError(error, `${app.name} restart mislukt.`));
    } finally {
      setLifecycleBusy(false);
    }
  };

  const requestRestartApproval = async () => {
    if (!app?.id || lifecycleBusy) return;
    setLifecycleBusy(true);
    try {
      const result = await appopsClient.requestApproval({
        intent: "container.restart",
        target: app.id,
        source: "manual",
        risk: app.criticality,
        policy: "approval_required",
        reason: "Protected app restart requires operator approval.",
        plan: [`Request approval to restart ${app.name}`, "Execute restart only after approval", "Verify container health after restart"],
        postChecks: ["Container is reachable", "App status updates in AppOps"],
      });
      showActionFeedback(result, `Approval aangevraagd voor ${app.name}.`, `Approval aangevraagd voor ${app.name}.`, `Approval aanvragen mislukt voor ${app.name}.`);
    } catch (error) {
      showError(formatOperatorError(error, `Approval aanvragen mislukt voor ${app.name}.`));
    } finally {
      setLifecycleBusy(false);
    }
  };

  const ignoreCurrentDiscovery = async () => {
    if (!app?.discovery?.id || discoveryBusy) return;
    setDiscoveryBusy(true);
    try {
      const result = await appopsClient.ignoreDiscoveredContainer(app.discovery.id);
      if (result.success) {
        setApp(current => current?.discovery ? {
          ...current,
          discoveryStatus: "ignored",
          lifecycle_state: "ignored",
          discovery: { ...current.discovery, importStatus: "ignored" },
        } : current);
        showSuccess(result.message || `${app.name} genegeerd in discovery review.`);
      } else {
        showError(result.message || `${app.name} negeren mislukt.`);
      }
    } catch (error) {
      showError(formatOperatorError(error, `${app.name} negeren mislukt.`));
    } finally {
      setDiscoveryBusy(false);
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex min-w-0 flex-col justify-between gap-4 xl:flex-row xl:items-center">
        <div className="flex min-w-0 items-center gap-4">
          <Link to="/apps">
            <Button variant="ghost" size="icon" className="text-slate-500 hover:text-slate-200">
              <ChevronLeft className="w-6 h-6" />
            </Button>
          </Link>
          <div className="min-w-0">
            <div className="flex min-w-0 flex-wrap items-center gap-3">
              <h2 className="min-w-0 truncate text-2xl font-bold tracking-tight text-white md:text-3xl">{app.name}</h2>
              <StatusChip status={app.status} />
              {app.protected && <Lock className="w-4 h-4 text-amber-500" />}
            </div>
            <p className="mt-1 truncate text-sm text-slate-400">{app.category} - {app.url || 'Geen URL'} {app.port && `:${app.port}`}</p>
          </div>
        </div>
        <div className="flex w-full flex-col gap-2 sm:flex-row sm:flex-wrap xl:w-auto xl:justify-end">
          {externalUrl ? (
            <a href={externalUrl} target="_blank" rel="noreferrer" className="w-full sm:w-auto">
              <Button variant="outline" className="w-full bg-slate-900 border-slate-800 text-slate-300">
                <ExternalLink className="w-4 h-4 mr-2" /> Open
              </Button>
            </a>
          ) : (
            <Button disabled title="Geen externe URL bekend voor deze app" variant="outline" className="w-full cursor-not-allowed border-slate-800 bg-slate-900 text-slate-500 sm:w-auto">
              <ExternalLink className="w-4 h-4 mr-2" /> Open
            </Button>
          )}
          <ActionButton
            decision={app.protected ? 'approval_required' : 'allowed'}
            risk={app.criticality}
            label={lifecycleBusy ? "Bezig..." : "Restart App"}
            className="w-full sm:w-auto"
            disabled={lifecycleBusy}
            onExecute={restartCurrentApp}
            onRequestApproval={requestRestartApproval}
          />
        </div>
      </div>

      {loadError && (
        <Card className="border-amber-500/25 bg-amber-500/10">
          <CardContent className="flex flex-col gap-4 p-4 md:flex-row md:items-center md:justify-between">
            <div className="flex gap-3">
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" />
              <div>
                <h3 className="text-sm font-bold text-amber-100">App detail deels geladen</h3>
                <p className="mt-1 text-sm text-amber-100/80">
                  Basisinformatie is zichtbaar, maar een live connectorpaneel kon niet worden geladen: {loadError}
                </p>
              </div>
            </div>
            <Button onClick={() => window.location.reload()} variant="outline" className="border-amber-500/30 bg-slate-950 text-amber-100">
              <RefreshCw className="mr-2 h-4 w-4" /> Opnieuw proberen
            </Button>
          </CardContent>
        </Card>
      )}

      <Card className={cn(
        "border-slate-800 bg-slate-900/50",
        reviewClosure.state === "complete" && "border-emerald-500/20 bg-emerald-500/5",
        reviewClosure.state === "connector_missing" && "border-amber-500/20 bg-amber-500/5",
        reviewClosure.state === "needs_review" && "border-blue-500/20 bg-blue-500/5",
        reviewClosure.state === "protected_review" && "border-amber-500/30 bg-amber-500/5"
      )}>
        <CardContent className="flex flex-col gap-4 p-4 md:flex-row md:items-center md:justify-between">
          <div className="flex min-w-0 items-start gap-3">
            <div className={cn(
              "mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded border",
              reviewClosure.state === "complete" ? "border-emerald-500/20 bg-emerald-500/10 text-emerald-400" : "border-amber-500/20 bg-amber-500/10 text-amber-300"
            )}>
              {reviewClosure.state === "complete" ? <ShieldCheck className="h-4 w-4" /> : <AlertTriangle className="h-4 w-4" />}
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <p className="text-sm font-bold text-white">{reviewClosure.title}</p>
                <StatusChip status={reviewClosure.status} className="scale-90 origin-left" />
              </div>
              <p className="mt-1 max-w-3xl text-xs leading-5 text-slate-400">{reviewClosure.description}</p>
              {reviewClosure.badges.length > 0 && (
                <div className="mt-3 flex flex-wrap gap-2">
                  {reviewClosure.badges.map((badge) => (
                    <Badge key={badge} variant="outline" className="border-slate-700 bg-slate-950 text-[10px] uppercase text-slate-300">
                      {badge}
                    </Badge>
                  ))}
                </div>
              )}
            </div>
          </div>
          {reviewClosure.actions.length > 0 && (
            <div className="flex shrink-0 flex-wrap gap-2">
              {reviewClosure.actions.map((action) => (
                <Link key={action.href} to={action.href}>
                  <Button size="sm" className={cn(
                    action.tone === "primary" ? "bg-blue-600 hover:bg-blue-500" : "border-slate-800 bg-slate-950"
                  )} variant={action.tone === "primary" ? "default" : "outline"}>
                    <Settings className="mr-2 h-4 w-4" /> {action.label}
                  </Button>
                </Link>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Tabs defaultValue="overview" className="space-y-6">
        <div className="overflow-x-auto pb-2 scrollbar-hide">
          <TabsList className="bg-slate-900 border-slate-800 inline-flex w-auto">
            <TabsTrigger value="overview">Overview</TabsTrigger>
            <TabsTrigger value="actions">Actions</TabsTrigger>
            <TabsTrigger value="logs">Logs</TabsTrigger>
            <TabsTrigger value="health">Health</TabsTrigger>
            <TabsTrigger value="connector">Connector</TabsTrigger>
            <TabsTrigger value="playbooks">Playbooks</TabsTrigger>
            <TabsTrigger value="policies">Policies</TabsTrigger>
            <TabsTrigger value="audit">Audit</TabsTrigger>
          </TabsList>
        </div>

        <TabsContent value="overview" className="space-y-6">
          <div className="grid grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1fr)_340px] 2xl:grid-cols-[minmax(0,1fr)_420px]">
            <div className="min-w-0 space-y-6">
              <Card className="bg-slate-900/50 border-slate-800">
                <CardHeader>
                  <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Live Resource Usage</CardTitle>
                </CardHeader>
                <CardContent className="h-[250px] w-full">
                  {resourceChartData.length > 0 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={resourceChartData}>
                      <defs>
                        <linearGradient id="colorCpu" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3}/>
                          <stop offset="95%" stopColor="#3b82f6" stopOpacity={0}/>
                        </linearGradient>
                        <linearGradient id="colorRam" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#8b5cf6" stopOpacity={0.3}/>
                          <stop offset="95%" stopColor="#8b5cf6" stopOpacity={0}/>
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                      <XAxis dataKey="name" stroke="#64748b" fontSize={10} tickLine={false} axisLine={false} />
                      <YAxis stroke="#64748b" fontSize={10} tickLine={false} axisLine={false} />
                      <Tooltip 
                        contentStyle={{ backgroundColor: '#0f172a', border: '1px solid #1e293b', borderRadius: '8px' }}
                        itemStyle={{ fontSize: '10px', fontWeight: 'bold' }}
                      />
                      <Area type="monotone" dataKey="cpu" stroke="#3b82f6" fillOpacity={1} fill="url(#colorCpu)" strokeWidth={2} name="CPU %" />
                      <Area type="monotone" dataKey="ram" stroke="#8b5cf6" fillOpacity={1} fill="url(#colorRam)" strokeWidth={2} name="RAM %" />
                    </AreaChart>
                  </ResponsiveContainer>
                  ) : (
                    <div className="flex h-full items-center justify-center rounded-lg border border-slate-800 bg-slate-950 text-sm text-slate-500">
                      Geen live resource metrics voor deze app-container.
                    </div>
                  )}
                </CardContent>
              </Card>

              {app.id === 'widefrog' && (
                <Card className="bg-slate-900/50 border-slate-800">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Widefrog Connector</CardTitle></CardHeader>
                  <CardContent className="space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Connector</p>
                        <StatusChip status={widefrogConnectorStatus} />
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Port</p>
                        <p className="text-xl font-bold text-white">{widefrogHealth?.port || 1207}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Queue</p>
                        <p className="text-xl font-bold text-white">{widefrogQueue?.total ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-rose-500/5 border border-rose-500/10">
                        <p className="text-[10px] text-rose-500 uppercase font-bold mb-1">Failed</p>
                        <p className="text-xl font-bold text-rose-400">{widefrogFailed?.failed ?? widefrogQueue?.failed ?? 0}</p>
                      </div>
                    </div>

                    {widefrogHealth?.status === 'missing_config' && (
                      <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-sm font-bold text-amber-500 mb-2">Widefrog configuratie ontbreekt</p>
                        <p className="text-xs text-amber-100 mb-3">Zet minimaal de URL. De API-key is optioneel en wordt alleen als secret reference getoond.</p>
                        <div className="flex flex-wrap gap-2 mb-3">
                          {(widefrogHealth.required_env_vars || ['WIDEFROG_URL']).map(envName => (
                            <span key={envName} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-400 font-mono">{envName}</span>
                          ))}
                          <span className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-500 font-mono">WIDEFROG_API_KEY optional</span>
                        </div>
                        <div className="flex gap-2">
                          <Link to={buildConnectorConfigLink("widefrog")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                          <Link to="/connectors"><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Status</Button></Link>
                        </div>
                      </div>
                    )}

                    {[widefrogQueue, widefrogFailed, widefrogActivity, widefrogDownloadStatus].some(summary => isWidefrogUnavailable(summary?.status)) && (
                      <div className="p-4 rounded-lg bg-blue-500/5 border border-blue-500/20">
                        <p className="text-sm font-bold text-blue-400 mb-1">Widefrog API endpoint nog niet beschikbaar</p>
                        <p className="text-xs text-slate-400">De Gateway connector is klaar. Widefrog moet de betreffende app-endpoints nog aanbieden voordat deze panelen live data tonen.</p>
                      </div>
                    )}

                    <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-center">
                        <p className="text-[10px] text-blue-400 uppercase font-bold mb-1">Active</p>
                        <p className="text-xl font-bold text-white">{widefrogQueue?.active ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-center">
                        <p className="text-[10px] text-slate-400 uppercase font-bold mb-1">Queued</p>
                        <p className="text-xl font-bold text-white">{widefrogQueue?.queued ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-center">
                        <p className="text-[10px] text-emerald-400 uppercase font-bold mb-1">Done</p>
                        <p className="text-xl font-bold text-white">{widefrogQueue?.completed ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-center">
                        <p className="text-[10px] text-rose-400 uppercase font-bold mb-1">Failed</p>
                        <p className="text-xl font-bold text-white">{widefrogQueue?.failed ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-center">
                        <p className="text-[10px] text-amber-400 uppercase font-bold mb-1">Downloads</p>
                        <p className="text-xl font-bold text-white">{widefrogDownloadStatus?.active ?? 0}</p>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Queue items</p>
                        {(widefrogQueue?.items || []).slice(0, 5).map((item, index) => (
                          <p key={index} className="text-[10px] text-slate-400 truncate">{widefrogItemLabel(item, `Queue item ${index + 1}`)}</p>
                        ))}
                        {(widefrogQueue?.items || []).length === 0 && <p className="text-xs text-slate-600">Geen queue items gemeld.</p>}
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Failed jobs</p>
                        {(widefrogFailed?.items || []).slice(0, 5).map((item, index) => (
                          <p key={index} className="text-[10px] text-rose-300 truncate">{widefrogItemLabel(item, `Failed job ${index + 1}`)}</p>
                        ))}
                        {(widefrogFailed?.items || []).length === 0 && <p className="text-xs text-slate-600">Geen failed jobs gemeld.</p>}
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Activity</p>
                        {widefrogActivity?.last_event && (
                          <p className="text-xs text-slate-300 truncate mb-2">Laatste: {widefrogItemLabel(widefrogActivity.last_event, 'event')}</p>
                        )}
                        {(widefrogActivity?.recent || []).slice(0, 4).map((item, index) => (
                          <p key={index} className="text-[10px] text-slate-500 truncate">{widefrogItemLabel(item, `Activity ${index + 1}`)}</p>
                        ))}
                        {(widefrogActivity?.recent || []).length === 0 && <p className="text-xs text-slate-600">Geen activiteit gemeld.</p>}
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Download status</p>
                        <div className="grid grid-cols-3 gap-2 text-center mb-3">
                          <span className="text-[10px] text-blue-400">Active {widefrogDownloadStatus?.active ?? 0}</span>
                          <span className="text-[10px] text-amber-400">Processing {widefrogDownloadStatus?.processing ?? 0}</span>
                          <span className="text-[10px] text-slate-400">Speed {String(widefrogDownloadStatus?.speed ?? 'n/a')}</span>
                        </div>
                        {(widefrogDownloadStatus?.items || []).slice(0, 4).map((item, index) => (
                          <p key={index} className="text-[10px] text-slate-500 truncate">{widefrogItemLabel(item, `Download ${index + 1}`)}</p>
                        ))}
                      </div>
                    </div>

                    <div className="flex flex-col md:flex-row gap-2">
                      <div className="flex gap-2 flex-1">
                        {widefrogRetryPreflight && (
                          <ActionImpactDrawer
                            action="widefrog.retry_failed"
                            target="widefrog"
                            risk={widefrogRetryPreflight.risk}
                            policy={widefrogRetryPreflight.policyDecision}
                            affectedApps={widefrogRetryPreflight.affectedApps}
                            plan={widefrogRetryPreflight.preChecks}
                            postChecks={widefrogRetryPreflight.postChecks}
                          />
                        )}
                        <ActionButton
                          decision={widefrogRetryPreflight?.policyDecision || 'allowed'}
                          risk={widefrogRetryPreflight?.risk || 'medium'}
                          label={widefrogBusy ? "Bezig..." : "Retry Failed"}
                          disabled={widefrogBusy || widefrogHealth?.status === 'missing_config'}
                          onExecute={retryWidefrogFailed}
                          className="flex-1"
                        />
                      </div>
                      <div className="flex gap-2 flex-1">
                        {widefrogScanPreflight && (
                          <ActionImpactDrawer
                            action="widefrog.scan_library"
                            target="widefrog"
                            risk={widefrogScanPreflight.risk}
                            policy={widefrogScanPreflight.policyDecision}
                            affectedApps={widefrogScanPreflight.affectedApps}
                            plan={widefrogScanPreflight.preChecks}
                            postChecks={widefrogScanPreflight.postChecks}
                          />
                        )}
                        <ActionButton
                          decision={widefrogScanPreflight?.policyDecision || 'allowed'}
                          risk={widefrogScanPreflight?.risk || 'medium'}
                          label={widefrogBusy ? "Bezig..." : "Scan Library"}
                          disabled={widefrogBusy || widefrogHealth?.status === 'missing_config'}
                          onExecute={scanWidefrogLibrary}
                          className="flex-1"
                        />
                      </div>
                    </div>

                    {widefrogActionResult && (
                      <ConnectorActionResultNotice
                        result={widefrogActionResult}
                        copy={{
                          connectorId: "widefrog",
                          connectorLabel: "Widefrog",
                          success: "Widefrog actie gestart.",
                          approval: "Widefrog approval aangevraagd.",
                          failure: "Widefrog actie mislukt.",
                        }}
                      />
                    )}
                  </CardContent>
                </Card>
              )}

              {app.discovery && (
                <Card className="bg-slate-900/50 border-slate-800">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Discovery Summary</CardTitle></CardHeader>
                  <CardContent className="space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">App type</p>
                        <p className="text-sm font-bold text-slate-200">{app.app_type || app.discovery.suggestedAppType}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Lifecycle</p>
                        <p className="text-sm font-bold text-blue-400">{app.lifecycle_state || app.discovery.importStatus}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Connector</p>
                        <p className="text-sm font-bold text-slate-200">{app.connector_type || app.discovery.connectorType || 'none'}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Confidence</p>
                        <p className="text-sm font-bold text-slate-200">{Math.round((app.discovery_confidence ?? app.discovery.confidence ?? 0) * 100)}%</p>
                      </div>
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Ports</p>
                        {(app.discovery.ports || []).map((port, index) => <p key={index} className="text-[10px] text-slate-400 truncate">{String(port)}</p>)}
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Mounts</p>
                        {(app.discovery.mounts || []).slice(0, 5).map((mount, index) => <p key={index} className="text-[10px] text-slate-400 truncate">{String(typeof mount === 'object' ? JSON.stringify(mount) : mount)}</p>)}
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Networks</p>
                        {(app.discovery.networks || []).map((network, index) => <p key={index} className="text-[10px] text-slate-400 truncate">{String(network)}</p>)}
                      </div>
                    </div>
                    <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                      <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Discovery reasons</p>
                      {(app.discovery_reasons || app.discovery.reasons || []).map((reason, index) => (
                        <p key={index} className="text-xs text-slate-400">{reason}</p>
                      ))}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Button asChild size="sm" className="bg-emerald-600 text-white hover:bg-emerald-500">
                        <Link to="/inventory/discovery">Import via Inventory</Link>
                      </Button>
                      <Button asChild size="sm" variant="outline" className="border-slate-800 bg-slate-950">
                        <Link to="/inventory/mapping">Map to existing</Link>
                      </Button>
                      <Button
                        size="sm"
                        onClick={ignoreCurrentDiscovery}
                        disabled={discoveryBusy || app.discovery.importStatus === "ignored" || app.discovery.importStatus === "managed"}
                        variant="outline"
                        className="border-slate-800 bg-slate-950"
                      >
                        {discoveryBusy ? "Bezig..." : "Ignore"}
                      </Button>
                    </div>
                  </CardContent>
                </Card>
              )}

              {app.id === 'sonarr' && (
                <Card className="bg-slate-900/50 border-slate-800">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Sonarr Connector</CardTitle></CardHeader>
                  <CardContent className="space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Connector</p>
                        <StatusChip status={connectorPanelStatus(sonarrHealth?.status)} />
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Queue</p>
                        <p className="text-xl font-bold text-white">{sonarrQueue?.total ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Wanted</p>
                        <p className="text-xl font-bold text-white">{sonarrWanted?.total ?? 0}</p>
                      </div>
                    </div>

                    {sonarrHealth?.status === 'missing_config' && (
                      <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-sm font-bold text-amber-500 mb-2">Sonarr configuratie ontbreekt</p>
                        <div className="flex flex-wrap gap-2 mb-3">
                          {(sonarrHealth.required_env_vars || ['SONARR_URL', 'SONARR_API_KEY']).map(envName => (
                            <span key={envName} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-400 font-mono">{envName}</span>
                          ))}
                        </div>
                        <div className="flex gap-2">
                          <Link to={buildConnectorConfigLink("sonarr")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                          <Link to="/connectors"><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Status</Button></Link>
                        </div>
                      </div>
                    )}

                    <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                      <div className="space-y-3">
                        <div className="flex gap-2">
                          <Input
                            value={sonarrSearch}
                            onChange={(event) => setSonarrSearch(event.target.value)}
                            placeholder="Zoek serie op titel..."
                            className="bg-slate-950 border-slate-800 text-slate-200"
                          />
                          <Button onClick={searchSonarr} disabled={sonarrBusy || !sonarrSearch.trim()} variant="outline" className="bg-slate-950 border-slate-800">
                            <Search className="w-4 h-4" />
                          </Button>
                        </div>
                        <div className="space-y-2 max-h-72 overflow-y-auto">
                          {sonarrResults.map(result => (
                            <button
                              key={`${result.tvdbId}-${result.title}`}
                              onClick={() => setSelectedSeries(result)}
                              className={cn(
                                "w-full text-left p-3 rounded-lg border transition-colors",
                                selectedSeries?.tvdbId === result.tvdbId ? "bg-blue-500/10 border-blue-500/30" : "bg-slate-950 border-slate-800 hover:border-slate-700"
                              )}
                            >
                              <div className="flex items-center justify-between gap-3">
                                <div>
                                  <p className="text-xs font-bold text-slate-100">{result.title} <span className="text-slate-500">({result.year || 'n/a'})</span></p>
                                  <p className="text-[10px] text-slate-500 line-clamp-2">{result.overview || 'Geen omschrijving.'}</p>
                                </div>
                                {result.existing && <StatusChip status="warning" />}
                              </div>
                            </button>
                          ))}
                        </div>
                      </div>

                      <div className="space-y-3">
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                          <div className="space-y-1">
                            <Label className="text-[10px] uppercase text-slate-500 font-bold">Root folder</Label>
                            <Input value={sonarrRootFolder} onChange={(event) => setSonarrRootFolder(event.target.value)} placeholder="/tv" className="bg-slate-950 border-slate-800 text-slate-200" />
                          </div>
                          <div className="space-y-1">
                            <Label className="text-[10px] uppercase text-slate-500 font-bold">Quality profile</Label>
                            <Input value={sonarrQualityProfile} onChange={(event) => setSonarrQualityProfile(event.target.value)} placeholder="1" className="bg-slate-950 border-slate-800 text-slate-200" />
                          </div>
                        </div>
                        <div className="flex flex-wrap gap-4 p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <label className="flex items-center gap-2 text-xs text-slate-300">
                            <Checkbox checked={sonarrMonitored} onCheckedChange={(checked) => setSonarrMonitored(checked === true)} />
                            Monitored
                          </label>
                          <label className="flex items-center gap-2 text-xs text-slate-300">
                            <Checkbox checked={sonarrSearchOnAdd} onCheckedChange={(checked) => setSonarrSearchOnAdd(checked === true)} />
                            Search on add
                          </label>
                        </div>
                        <div className="flex gap-2">
                          {sonarrPreflight && (
                            <ActionImpactDrawer
                              action="sonarr.add_series"
                              target="sonarr"
                              risk={sonarrPreflight.risk}
                              policy={sonarrPreflight.policyDecision}
                              affectedApps={sonarrPreflight.affectedApps}
                              plan={sonarrPreflight.preChecks}
                              postChecks={sonarrPreflight.postChecks}
                            />
                          )}
                          <ActionButton
                            decision={sonarrPreflight?.policyDecision || 'allowed'}
                            risk={sonarrPreflight?.risk || 'low'}
                            label={sonarrBusy ? "Bezig..." : "Add Series"}
                            disabled={sonarrBusy || !selectedSeries || sonarrHealth?.status === 'missing_config'}
                            onExecute={addSelectedSonarrSeries}
                            className="flex-1"
                          />
                        </div>
                        {sonarrAddDisabledReason && (
                          <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-slate-400">
                            {sonarrAddDisabledReason}
                            {sonarrHealth?.status === 'missing_config' && (
                              <Link to={buildConnectorConfigLink("sonarr")} className="ml-2 font-bold text-blue-300 hover:text-blue-200">
                                Open Sonarr setup
                              </Link>
                            )}
                          </div>
                        )}
                        {sonarrActionResult && (
                          <ConnectorActionResultNotice
                            result={sonarrActionResult}
                            copy={{
                              connectorId: "sonarr",
                              connectorLabel: "Sonarr",
                              success: "Serie toegevoegd aan Sonarr.",
                              approval: "Sonarr approval aangevraagd.",
                              failure: "Sonarr actie mislukt.",
                            }}
                          />
                        )}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Queue</p>
                        <div className="grid grid-cols-4 gap-2 text-center mb-3">
                          <span className="text-[10px] text-blue-400">Active {sonarrQueue?.downloading ?? 0}</span>
                          <span className="text-[10px] text-slate-400">Queued {sonarrQueue?.queued ?? 0}</span>
                          <span className="text-[10px] text-rose-400">Failed {sonarrQueue?.failed ?? 0}</span>
                          <span className="text-[10px] text-amber-400">Stalled {sonarrQueue?.stalled ?? 0}</span>
                        </div>
                        {(sonarrQueue?.items || []).slice(0, 4).map(item => (
                          <p key={`${item.id}-${item.title}`} className="text-[10px] text-slate-500 truncate">{item.title}</p>
                        ))}
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Wanted / Missing</p>
                        {(sonarrWanted?.items || []).slice(0, 5).map((item, index) => (
                          <p key={index} className="text-[10px] text-slate-500 truncate">
                            {String(item.seriesTitle || item.title || 'Missing episode')}
                          </p>
                        ))}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}

              {app.discoveryStatus && app.discoveryStatus !== 'managed' && (
                <Card className="bg-amber-500/5 border-amber-500/20">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-amber-400">Setup checklist</CardTitle></CardHeader>
                  <CardContent className="space-y-2 text-xs text-amber-100">
                    {setupChecklist.map(item => (
                      <div key={item} className="flex items-center gap-2">
                        <div className="w-1.5 h-1.5 rounded-full bg-amber-400" />
                        <span>{item}</span>
                      </div>
                    ))}
                  </CardContent>
                </Card>
              )}

              {app.id === 'prowlarr' && (
                <Card className="bg-slate-900/50 border-slate-800">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Prowlarr Connector</CardTitle></CardHeader>
                  <CardContent className="space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Connector</p>
                        <StatusChip status={prowlarrConnectorStatus} />
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Indexers</p>
                        <p className="text-xl font-bold text-white">{prowlarrIndexers?.total ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Enabled</p>
                        <p className="text-xl font-bold text-white">{prowlarrIndexers?.enabled ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-[10px] text-amber-500 uppercase font-bold mb-1">Failing</p>
                        <p className="text-xl font-bold text-amber-400">{prowlarrIndexers?.failing ?? 0}</p>
                      </div>
                    </div>

                    {prowlarrHealth?.status === 'missing_config' && (
                      <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-sm font-bold text-amber-500 mb-2">Prowlarr configuratie ontbreekt</p>
                        <div className="flex flex-wrap gap-2 mb-3">
                          {(prowlarrHealth.required_env_vars || ['PROWLARR_URL', 'PROWLARR_API_KEY']).map(envName => (
                            <span key={envName} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-400 font-mono">{envName}</span>
                          ))}
                        </div>
                        <div className="flex gap-2">
                          <Link to={buildConnectorConfigLink("prowlarr")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                          <Link to="/connectors"><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Status</Button></Link>
                        </div>
                      </div>
                    )}

                    {[prowlarrIndexers, prowlarrApplications, prowlarrIndexerHealth, prowlarrSync].some(summary => isProwlarrUnavailable(summary?.status)) && (
                      <div className="p-4 rounded-lg bg-blue-500/5 border border-blue-500/20">
                        <p className="text-sm font-bold text-blue-400 mb-1">Prowlarr endpoint nog niet volledig beschikbaar</p>
                        <p className="text-xs text-slate-400">De Gateway gebruikt alleen read-only Prowlarr endpoints. Muterende indexer- en release-acties blijven geblokkeerd.</p>
                      </div>
                    )}

                    <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                      <div className="space-y-3">
                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Indexer Health</p>
                          <div className="flex flex-wrap gap-2 mb-3">
                            <span className="text-[10px] text-blue-400">Torrent {prowlarrIndexers?.protocols.torrent ?? 0}</span>
                            <span className="text-[10px] text-purple-400">Usenet {prowlarrIndexers?.protocols.usenet ?? 0}</span>
                            <span className="text-[10px] text-slate-400">Disabled {prowlarrIndexers?.disabled ?? 0}</span>
                          </div>
                          {(prowlarrIndexers?.items || []).slice(0, 6).map(indexer => (
                            <div key={`${indexer.id}-${indexer.name}`} className="flex items-center justify-between gap-3 py-2 border-t border-slate-800/70 first:border-t-0">
                              <div className="min-w-0">
                                <p className="text-xs font-bold text-slate-100 truncate">{indexer.name}</p>
                                <p className="text-[10px] text-slate-500">{indexer.protocol} - {indexer.privacy}</p>
                              </div>
                              <StatusChip status={indexer.status === 'ok' ? 'healthy' : indexer.status} className="shrink-0" />
                            </div>
                          ))}
                        </div>

                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Warnings / Errors</p>
                          {!(prowlarrIndexerHealth?.warnings.length || prowlarrIndexerHealth?.errors.length) && (
                            <p className="text-xs text-slate-500">Geen Prowlarr health issues gemeld.</p>
                          )}
                          {(prowlarrIndexerHealth?.warnings || []).map((warning, index) => (
                            <p key={`warning-${index}`} className="text-xs text-amber-400 py-1">{warning}</p>
                          ))}
                          {(prowlarrIndexerHealth?.errors || []).map((error, index) => (
                            <p key={`error-${index}`} className="text-xs text-rose-400 py-1">{error}</p>
                          ))}
                        </div>
                      </div>

                      <div className="space-y-3">
                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">App Sync</p>
                          <div className="grid grid-cols-2 gap-2 mb-3 text-xs text-slate-400">
                            <span>Apps {prowlarrSync?.applicationsConfigured ?? prowlarrApplications?.total ?? 0}</span>
                            <span>Indexers {prowlarrSync?.indexersConfigured ?? prowlarrIndexers?.total ?? 0}</span>
                            <span>Enabled {prowlarrSync?.indexersEnabled ?? prowlarrIndexers?.enabled ?? 0}</span>
                            <span>Health issues {(prowlarrSync?.healthWarnings ?? 0) + (prowlarrSync?.healthErrors ?? 0)}</span>
                          </div>
                          {(prowlarrApplications?.items || []).map(application => (
                            <div key={`${application.id}-${application.name}`} className="flex items-center justify-between gap-3 py-2 border-t border-slate-800/70 first:border-t-0">
                              <div className="min-w-0">
                                <p className="text-xs font-bold text-slate-100 truncate">{application.name}</p>
                                <p className="text-[10px] text-slate-500">{application.implementation} - {application.syncLevel}</p>
                              </div>
                              <StatusChip status={application.status === 'ok' ? 'healthy' : application.status} className="shrink-0" />
                            </div>
                          ))}
                        </div>

                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-3">
                          <div>
                            <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Search Test</p>
                            <p className="text-[10px] text-slate-500">Read-only diagnose. Geen grab, download of downloadUrl wordt uitgevoerd of getoond.</p>
                          </div>
                          <div className="flex gap-2">
                            <Input
                              value={prowlarrSearch}
                              onChange={(event) => setProwlarrSearch(event.target.value)}
                              placeholder="Test indexer search..."
                              className="bg-slate-950 border-slate-800 text-slate-200"
                            />
                            <Button onClick={runProwlarrSearchTest} disabled={prowlarrBusy || !prowlarrSearch.trim() || prowlarrHealth?.status === 'missing_config'} variant="outline" className="bg-slate-950 border-slate-800">
                              <Search className="w-4 h-4" />
                            </Button>
                          </div>
                          <div className="space-y-2 max-h-56 overflow-y-auto">
                            {prowlarrResults.map((result, index) => (
                              <div key={`${result.title}-${index}`} className="p-2 rounded border border-slate-800 bg-slate-900/60">
                                <div className="flex items-center justify-between gap-2">
                                  <p className="text-xs font-bold text-slate-100 truncate">{result.title}</p>
                                  <span className="text-[10px] text-emerald-400 shrink-0">No download</span>
                                </div>
                                <p className="text-[10px] text-slate-500">{result.indexer} - {result.protocol} - {result.category}</p>
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}

              {app.id === 'plex' && (
                <Card className="bg-slate-900/50 border-slate-800">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Plex Connector</CardTitle></CardHeader>
                  <CardContent className="space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Connector</p>
                        <StatusChip status={plexConnectorStatus} />
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Libraries</p>
                        <p className="text-xl font-bold text-white">{plexLibraries?.total ?? plexServer?.libraryCount ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Active Streams</p>
                        <p className="text-xl font-bold text-white">{plexStreams?.total ?? plexSessions?.total ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-[10px] text-amber-500 uppercase font-bold mb-1">Transcodes</p>
                        <p className="text-xl font-bold text-amber-400">{plexStreams?.transcoding ?? 0}</p>
                      </div>
                    </div>

                    {plexHealth?.status === 'missing_config' && (
                      <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-sm font-bold text-amber-500 mb-2">Plex configuratie ontbreekt</p>
                        <div className="flex flex-wrap gap-2 mb-3">
                          {(plexHealth.required_env_vars || ['PLEX_URL', 'PLEX_TOKEN']).map(envName => (
                            <span key={envName} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-400 font-mono">{envName}</span>
                          ))}
                        </div>
                        <div className="flex gap-2">
                          <Link to={buildConnectorConfigLink("plex")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                          <Link to="/connectors"><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Status</Button></Link>
                        </div>
                      </div>
                    )}

                    {plexHealth?.status === 'auth_failed' && (
                      <div className="p-4 rounded-lg bg-rose-500/5 border border-rose-500/20">
                        <p className="text-sm font-bold text-rose-400 mb-1">Plex token rejected</p>
                        <p className="text-xs text-slate-400 mb-3">Controleer `PLEX_TOKEN`; de token wordt niet getoond of gelogd.</p>
                        <Link to={buildConnectorConfigLink("plex")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                      </div>
                    )}

                    <div className="grid grid-cols-1 xl:grid-cols-[1fr_320px] gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <div className="flex items-center justify-between gap-3 mb-3">
                          <div>
                            <p className="text-[10px] text-slate-500 uppercase font-bold">Libraries</p>
                            <p className="text-[10px] text-slate-500">Scan acties zijn policy-aware en verwijderen geen media.</p>
                          </div>
                          <ActionButton decision="approval_required" risk="high" label={plexBusy ? "Bezig..." : "Scan All"} disabled={plexBusy || plexHealth?.status === 'missing_config'} onRequestApproval={() => runPlexScan()} />
                        </div>
                        <div className="space-y-2">
                          {(plexLibraries?.libraries || []).map(library => (
                            <div key={library.id} className="grid grid-cols-1 lg:grid-cols-[1fr_120px_140px] gap-3 p-3 rounded border border-slate-800 bg-slate-900/60">
                              <div className="min-w-0">
                                <p className="text-xs font-bold text-slate-100 truncate">{library.title}</p>
                                <p className="text-[10px] text-slate-500">{library.type} - {library.itemCount} items - {library.locations.join(', ') || 'no safe path'}</p>
                              </div>
                              <StatusChip status="healthy" />
                              <ActionButton decision="allowed" risk="medium" label={plexBusy ? "Bezig..." : "Scan"} disabled={plexBusy || plexHealth?.status === 'missing_config'} onExecute={() => runPlexScan(library.id)} />
                            </div>
                          ))}
                        </div>
                      </div>

                      <div className="space-y-3">
                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Server</p>
                          <p className="text-sm font-bold text-slate-100">{plexServer?.friendlyName || plexHealth?.friendlyName || 'Plex'}</p>
                          <p className="text-[10px] text-slate-500">{plexServer?.platform || 'unknown'} - {plexServer?.version || plexHealth?.version || 'unknown version'}</p>
                          {safeMachineId && <p className="text-[10px] text-slate-600 font-mono mt-2">machine {safeMachineId}...</p>}
                        </div>
                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Stream Summary</p>
                          <div className="grid grid-cols-2 gap-2 text-xs text-slate-400">
                            <span>Direct play {plexStreams?.directPlay ?? 0}</span>
                            <span>Direct stream {plexStreams?.directStream ?? 0}</span>
                            <span>Transcode {plexStreams?.transcoding ?? 0}</span>
                            <span>{formatPlexBandwidth(plexStreams?.bandwidth)}</span>
                          </div>
                        </div>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Active Sessions</p>
                        {(plexSessions?.sessions || []).map(session => (
                          <div key={session.id} className="flex items-center justify-between gap-3 py-2 border-t border-slate-800/70 first:border-t-0">
                            <div className="min-w-0">
                              <p className="text-xs font-bold text-slate-100 truncate">{session.title}</p>
                              <p className="text-[10px] text-slate-500">{session.user} - {session.player} - {session.ipAddress}</p>
                            </div>
                            <span className={cn("text-[10px] shrink-0", session.videoDecision === 'transcode' ? "text-amber-400" : "text-emerald-400")}>{session.videoDecision}</span>
                          </div>
                        ))}
                        {!plexSessions?.sessions.length && <p className="text-xs text-slate-500">Geen actieve Plex streams.</p>}
                      </div>

                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Recent Media</p>
                        {(plexRecent?.items || []).slice(0, 6).map(item => (
                          <div key={item.id} className="flex items-center justify-between gap-3 py-2 border-t border-slate-800/70 first:border-t-0">
                            <div className="min-w-0">
                              <p className="text-xs font-bold text-slate-100 truncate">{item.title}</p>
                              <p className="text-[10px] text-slate-500">{item.library} - {item.type}{item.year ? ` - ${item.year}` : ''}</p>
                            </div>
                            <span className="text-[10px] text-slate-500 shrink-0">{item.addedAt ? new Date(item.addedAt).toLocaleDateString() : 'recent'}</span>
                          </div>
                        ))}
                      </div>
                    </div>

                    {plexActionResult && (
                      <ConnectorActionResultNotice
                        result={plexActionResult}
                        copy={{
                          connectorId: "plex",
                          connectorLabel: "Plex",
                          success: "Plex scan gestart.",
                          approval: "Plex scan-approval aangevraagd.",
                          failure: "Plex scan vereist aandacht.",
                        }}
                      />
                    )}
                  </CardContent>
                </Card>
              )}

              {(app.id === 'nginx_proxy_manager' || app.id === 'npm' || app.id === 'nginxproxymanager') && (
                <Card className="bg-slate-900/50 border-slate-800">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Nginx Proxy Manager Connector</CardTitle></CardHeader>
                  <CardContent className="space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Connector</p>
                        <StatusChip status={npmConnectorStatus} />
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Proxy Hosts</p>
                        <p className="text-xl font-bold text-white">{npmDetailsLoading ? '...' : npmExposure?.totalProxyHosts ?? npmHealth?.proxyHostCount ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-[10px] text-amber-500 uppercase font-bold mb-1">Cert Watch</p>
                        <p className="text-xl font-bold text-amber-400">{npmDetailsLoading ? '...' : (npmExposure?.hostsWithExpiringCertificate ?? 0) + (npmExposure?.hostsWithExpiredCertificate ?? 0)}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-rose-500/5 border border-rose-500/20">
                        <p className="text-[10px] text-rose-400 uppercase font-bold mb-1">Warnings</p>
                        <p className="text-xl font-bold text-rose-300">{npmDetailsLoading ? '...' : npmWarnings?.total ?? npmExposure?.warnings?.length ?? 0}</p>
                      </div>
                    </div>

                    {npmDetailsLoading && (
                      <div className="p-4 rounded-lg bg-blue-500/5 border border-blue-500/20">
                        <p className="text-sm font-bold text-blue-200 mb-1">NPM details laden</p>
                        <p className="text-xs text-blue-100/70">Proxy hosts, certificaten en security warnings worden live opgehaald.</p>
                      </div>
                    )}

                    {npmLoadWarning && (
                      <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-sm font-bold text-amber-300 mb-1">NPM details deels geladen</p>
                        <p className="text-xs text-amber-100/75">{npmLoadWarning}</p>
                      </div>
                    )}

                    {npmHealth?.status === 'missing_config' && (
                      <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-sm font-bold text-amber-500 mb-2">Nginx Proxy Manager configuratie ontbreekt</p>
                        <div className="flex flex-wrap gap-2 mb-3">
                          {(npmHealth.required_env_vars || ['NPM_URL', 'NPM_IDENTITY', 'NPM_SECRET']).map(envName => (
                            <span key={envName} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-400 font-mono">{envName}</span>
                          ))}
                        </div>
                        <div className="flex gap-2">
                          <Link to={buildConnectorConfigLink("nginx_proxy_manager")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                          <Link to="/connectors"><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Status</Button></Link>
                        </div>
                      </div>
                    )}

                    {npmHealth?.status === 'auth_failed' && (
                      <div className="p-4 rounded-lg bg-rose-500/5 border border-rose-500/20">
                        <p className="text-sm font-bold text-rose-400 mb-1">Nginx Proxy Manager login failed or token rejected</p>
                        <p className="text-xs text-slate-400 mb-3">Controleer `NPM_IDENTITY` en `NPM_SECRET`; secrets worden niet getoond of gelogd.</p>
                        <Link to={buildConnectorConfigLink("nginx_proxy_manager")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                      </div>
                    )}

                    <div className="grid grid-cols-1 xl:grid-cols-[1fr_320px] gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <div className="flex items-center justify-between gap-3 mb-3">
                          <div>
                            <p className="text-[10px] text-slate-500 uppercase font-bold">Proxy Host Inventory</p>
                            <p className="text-[10px] text-slate-500">Read-only exposure, target en protection view.</p>
                          </div>
                          <PolicyBadge decision="allowed" />
                        </div>
                        <div className="space-y-2">
                          {npmProxyHostItems.map(host => {
                            const cert = npmCertificateItems.find(item => item.id === host.certificateId);
                            const accessList = npmAccessListItems.find(item => item.id === host.accessListId);
                            const domainNames = Array.isArray(host.domainNames) ? host.domainNames : [];
                            return (
                              <div key={String(host.id)} className="grid grid-cols-1 lg:grid-cols-[1fr_170px_130px] gap-3 p-3 rounded border border-slate-800 bg-slate-900/60">
                                <div className="min-w-0">
                                  <p className="text-xs font-bold text-blue-300 truncate">{domainNames.join(', ') || 'unknown domain'}</p>
                                  <p className="text-[10px] text-slate-500">{host.forwardScheme}://{host.forwardHost}:{host.forwardPort}</p>
                                </div>
                                <div className="flex flex-wrap gap-1">
                                  <span className={cn("px-1.5 py-0.5 rounded text-[9px] font-bold uppercase border", host.enabled ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/20" : "bg-slate-900 text-slate-500 border-slate-800")}>{host.enabled ? 'enabled' : 'disabled'}</span>
                                  <span className={cn("px-1.5 py-0.5 rounded text-[9px] font-bold uppercase border", host.sslForced ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/20" : "bg-amber-500/10 text-amber-400 border-amber-500/20")}>{host.sslForced ? 'ssl forced' : 'ssl open'}</span>
                                  {host.websocketSupport && <span className="px-1.5 py-0.5 rounded text-[9px] font-bold uppercase border bg-blue-500/10 text-blue-300 border-blue-500/20">websocket</span>}
                                </div>
                                <div className="text-[10px] text-slate-500">
                                  <p>{cert ? `${cert.provider} ${cert.expiresInDays ?? '?'}d` : 'no certificate'}</p>
                                  <p>{accessList ? accessList.name : 'no access list'}</p>
                                </div>
                              </div>
                            );
                          })}
                          {npmProxyHostItems.length === 0 && (
                            <p className="text-xs text-slate-500">
                              {npmDetailsLoading ? 'Proxy hosts laden...' : 'Geen proxy hosts gevonden.'}
                            </p>
                          )}
                        </div>
                      </div>

                      <div className="space-y-3">
                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Exposure Summary</p>
                          <div className="grid grid-cols-2 gap-2 text-xs text-slate-400">
                            <span>Enabled {npmExposure?.enabledProxyHosts ?? 0}</span>
                            <span>No cert {npmExposure?.hostsWithoutCertificate ?? 0}</span>
                            <span>No access {npmExposure?.hostsWithoutAccessList ?? 0}</span>
                            <span>No SSL force {npmExposure?.hostsWithoutSslForce ?? 0}</span>
                            <span>Websocket {npmExposure?.hostsWithWebsocket ?? 0}</span>
                            <span>Public {npmExposure?.publicHosts ?? 0}</span>
                          </div>
                        </div>
                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Open in NPM</p>
                          <p className="text-xs text-slate-400 mb-3">{npmHealth?.url || (npmDetailsLoading ? 'NPM URL laden...' : 'NPM URL niet geconfigureerd')}</p>
                          {npmHealth?.url && (
                            <a href={npmHealth.url} target="_blank" rel="noreferrer">
                              <Button size="sm" variant="outline" className="bg-slate-950 border-slate-800"><ExternalLink className="w-4 h-4 mr-2" /> Open</Button>
                            </a>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Certificates</p>
                        {npmCertificateItems.slice(0, 6).map(cert => {
                          const domainNames = Array.isArray(cert.domainNames) ? cert.domainNames : [];
                          return (
                          <div key={String(cert.id)} className="py-2 border-t border-slate-800/70 first:border-t-0">
                            <p className="text-xs font-bold text-slate-100 truncate">{cert.niceName || domainNames.join(', ') || 'unknown certificate'}</p>
                            <p className={cn("text-[10px]", cert.isExpired ? "text-rose-400" : cert.isExpiringSoon ? "text-amber-400" : "text-slate-500")}>{cert.provider} - {cert.expiresInDays ?? '?'} dagen</p>
                          </div>
                          );
                        })}
                        {npmCertificateItems.length === 0 && (
                          <p className="text-xs text-slate-500">
                            {npmDetailsLoading ? 'Certificaten laden...' : 'Geen certificaten gevonden.'}
                          </p>
                        )}
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Access Lists</p>
                        {npmAccessListItems.map(list => (
                          <div key={String(list.id)} className="py-2 border-t border-slate-800/70 first:border-t-0">
                            <p className="text-xs font-bold text-slate-100 truncate">{list.name}</p>
                            <p className="text-[10px] text-slate-500">{list.authorizationType} - {list.itemsCount} items - {list.clientsCount} clients</p>
                          </div>
                        ))}
                        {npmAccessListItems.length === 0 && (
                          <p className="text-xs text-slate-500">
                            {npmDetailsLoading ? 'Access lists laden...' : 'Geen access lists gevonden.'}
                          </p>
                        )}
                      </div>
                      <div className="p-3 rounded-lg bg-rose-500/5 border border-rose-500/20">
                        <p className="text-[10px] text-rose-400 uppercase font-bold mb-2">Security Warnings</p>
                        {npmWarningItems.slice(0, 6).map(warning => (
                          <div key={`${warning.type}-${warning.title}`} className="py-2 border-t border-rose-500/10 first:border-t-0">
                            <p className="text-xs font-bold text-slate-100">{warning.title}</p>
                            <p className="text-[10px] text-slate-500">{warning.severity} - {warning.suggestedAction}</p>
                          </div>
                        ))}
                        {npmWarningItems.length === 0 && (
                          <p className="text-xs text-slate-500">
                            {npmDetailsLoading ? 'Security warnings laden...' : 'Geen NPM security warnings.'}
                          </p>
                        )}
                        <Link to="/network"><Button size="sm" variant="outline" className="mt-3 bg-slate-950 border-slate-800">Network/Safety</Button></Link>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}

              {app.id === 'authentik' && (
                <Card className="bg-slate-900/50 border-slate-800">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Authentik Connector</CardTitle></CardHeader>
                  <CardContent className="space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Connector</p>
                        <StatusChip status={authentikConnectorStatus} />
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Applications</p>
                        <p className="text-xl font-bold text-white">{authentikApplications?.total ?? authentikHealth?.applicationCount ?? 0}</p>
                      </div>
                      <div className={cn("p-3 rounded-lg border", authentikOutpostHealth?.available ? "bg-emerald-500/5 border-emerald-500/20" : authentikOutpostHealth?.reachable ? "bg-blue-500/5 border-blue-500/20" : "bg-amber-500/5 border-amber-500/20")}>
                        <p className={cn("text-[10px] uppercase font-bold mb-1", authentikOutpostHealth?.available ? "text-emerald-500" : authentikOutpostHealth?.reachable ? "text-blue-400" : "text-amber-400")}>Outpost</p>
                        <p className={cn("text-xl font-bold", authentikOutpostHealth?.available ? "text-emerald-300" : authentikOutpostHealth?.reachable ? "text-blue-300" : "text-amber-300")}>
                          {authentikOutpostHealth?.available ? 'Healthy' : authentikOutpostHealth?.reachable ? 'Reachable' : 'Unverified'}
                        </p>
                        <p className="mt-1 text-[10px] text-slate-500">
                          {authentikOutpostHealth?.available ? 'Health reported' : authentikOutpostHealth?.reachable ? 'Health telemetry unavailable' : 'No verified telemetry'}
                        </p>
                      </div>
                      <div className="p-3 rounded-lg bg-rose-500/5 border border-rose-500/20">
                        <p className="text-[10px] text-rose-400 uppercase font-bold mb-1">Warnings</p>
                        <p className="text-xl font-bold text-rose-300">{authentikWarnings?.total ?? 0}</p>
                      </div>
                    </div>

                    {authentikHealth?.status === 'missing_config' && (
                      <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-sm font-bold text-amber-500 mb-2">Authentik configuratie ontbreekt</p>
                        <div className="flex flex-wrap gap-2 mb-3">
                          {(authentikHealth.required_env_vars || ['AUTHENTIK_URL', 'AUTHENTIK_TOKEN']).map(envName => (
                            <span key={envName} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-400 font-mono">{envName}</span>
                          ))}
                        </div>
                        <div className="flex gap-2">
                          <Link to={buildConnectorConfigLink("authentik")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                          <Link to="/connectors"><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Status</Button></Link>
                        </div>
                      </div>
                    )}

                    {authentikHealth?.status === 'auth_failed' && (
                      <div className="p-4 rounded-lg bg-rose-500/5 border border-rose-500/20">
                        <p className="text-sm font-bold text-rose-400 mb-1">Authentik token rejected</p>
                        <p className="text-xs text-slate-400 mb-3">Controleer `AUTHENTIK_TOKEN`; tokens worden niet getoond of gelogd.</p>
                        <Link to={buildConnectorConfigLink("authentik")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                      </div>
                    )}

                    <div className="grid grid-cols-1 xl:grid-cols-[1fr_320px] gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <div className="flex items-center justify-between gap-3 mb-3">
                          <div>
                            <p className="text-[10px] text-slate-500 uppercase font-bold">Applications & Providers</p>
                            <p className="text-[10px] text-slate-500">Read-only SSO inventory met provider-koppeling.</p>
                          </div>
                          <PolicyBadge decision="allowed" />
                        </div>
                        <div className="space-y-2">
                          {(authentikApplications?.items || []).map(item => {
                            const provider = (authentikProviders?.items || []).find(providerItem => String(providerItem.id) === String(item.providerId) || providerItem.assignedApplicationSlug === item.slug);
                            return (
                              <div key={String(item.id || item.slug)} className="grid grid-cols-1 lg:grid-cols-[1fr_180px_120px] gap-3 p-3 rounded border border-slate-800 bg-slate-900/60">
                                <div className="min-w-0">
                                  <p className="text-xs font-bold text-blue-300 truncate">{item.name}</p>
                                  <p className="text-[10px] text-slate-500 truncate">{item.launchUrl || item.slug}</p>
                                </div>
                                <div className="text-[10px] text-slate-400">
                                  <p>{provider?.name || 'no provider'}</p>
                                  <p className="text-slate-600">{provider?.providerType || 'unknown'}</p>
                                </div>
                                <StatusChip status={provider ? "healthy" : "warning"} className="scale-90 origin-left" />
                              </div>
                            );
                          })}
                          {!authentikApplications?.items.length && <p className="text-xs text-slate-500">Geen Authentik applications gevonden.</p>}
                        </div>
                      </div>

                      <div className="space-y-3">
                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">System</p>
                          <div className="space-y-1 text-xs text-slate-400">
                            <p>Version {authentikHealth?.version || authentikSystem?.version || 'unknown'}</p>
                            <p>Brand {authentikSystem?.brand || 'n/a'}</p>
                            <p>Outposts {authentikOutposts?.total ?? 0}</p>
                            <p>Reachability {authentikOutpostHealth?.reachabilityStatus || 'not checked'}</p>
                            <p>Flows {authentikFlows?.total ?? 0}</p>
                            <p>Policies {authentikPolicies?.enabled ?? 0} enabled</p>
                          </div>
                        </div>
                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Open in Authentik</p>
                          <p className="text-xs text-slate-400 mb-3">{authentikHealth?.url || authentikSystem?.url || 'Authentik URL niet geconfigureerd'}</p>
                          {(authentikHealth?.url || authentikSystem?.url) && (
                            <a href={authentikHealth?.url || authentikSystem?.url} target="_blank" rel="noreferrer">
                              <Button size="sm" variant="outline" className="bg-slate-950 border-slate-800"><ExternalLink className="w-4 h-4 mr-2" /> Open</Button>
                            </a>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Proxy Providers</p>
                        {(authentikProxyProviders?.items || []).map(provider => (
                          <div key={String(provider.id)} className="py-2 border-t border-slate-800/70 first:border-t-0">
                            <p className="text-xs font-bold text-slate-100 truncate">{provider.name}</p>
                            <p className="text-[10px] text-slate-500 truncate">{provider.externalHost || 'no external host'}</p>
                            <p className="text-[10px] text-slate-600">{provider.assignedApplicationSlug || 'no app assignment'}</p>
                          </div>
                        ))}
                        {!authentikProxyProviders?.items.length && <p className="text-xs text-slate-500">Geen proxy providers gevonden.</p>}
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">OAuth/OIDC Providers</p>
                        {(authentikOAuth2Providers?.items || []).map(provider => (
                          <div key={String(provider.id)} className="py-2 border-t border-slate-800/70 first:border-t-0">
                            <p className="text-xs font-bold text-slate-100 truncate">{provider.name}</p>
                            <p className="text-[10px] text-slate-500">{provider.redirectUriCount} redirect URI(s)</p>
                            <p className="text-[10px] text-slate-600">{provider.assignedApplicationSlug || 'no app assignment'}</p>
                          </div>
                        ))}
                        {!authentikOAuth2Providers?.items.length && <p className="text-xs text-slate-500">Geen OAuth/OIDC providers gevonden.</p>}
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Outposts</p>
                        {(authentikOutpostHealth?.items || authentikOutposts?.items || []).map(outpost => (
                          <div key={String(outpost.id)} className="py-2 border-t border-slate-800/70 first:border-t-0">
                            <p className="text-xs font-bold text-slate-100 truncate">{outpost.name}</p>
                            <p className="text-[10px] text-slate-500">{outpost.type} - {outpost.health} - {outpost.providerCount} providers</p>
                          </div>
                        ))}
                        {!authentikOutposts?.items.length && <p className="text-xs text-slate-500">Geen outposts gevonden.</p>}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 xl:grid-cols-[1fr_320px] gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Auth Coverage</p>
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-2 mb-3 text-xs text-slate-400">
                          <span>Public {authentikCoverage?.summary.totalPublicHosts ?? 0}</span>
                          <span>Protected {authentikCoverage?.summary.protectedHosts ?? 0}</span>
                          <span>Likely {authentikCoverage?.summary.likelyProtectedHosts ?? 0}</span>
                          <span>Open {authentikCoverage?.summary.unprotectedHosts ?? 0}</span>
                        </div>
                        <div className="space-y-2">
                          {(authentikCoverage?.publicHosts || []).slice(0, 6).map(host => (
                            <div key={`${host.hostId}-${host.domains.join(',')}`} className="flex items-center justify-between gap-3 p-2 rounded border border-slate-800 bg-slate-900/60">
                              <div className="min-w-0">
                                <p className="text-xs font-bold text-slate-100 truncate">{host.domains.join(', ')}</p>
                                <p className="text-[10px] text-slate-500 truncate">{host.target}</p>
                              </div>
                              <span className={cn("px-1.5 py-0.5 rounded text-[9px] font-bold uppercase border shrink-0", host.coverageStatus === 'protected' ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/20" : host.coverageStatus === 'likely_protected' ? "bg-amber-500/10 text-amber-400 border-amber-500/20" : "bg-rose-500/10 text-rose-400 border-rose-500/20")}>{host.coverageStatus.replace('_', ' ')}</span>
                            </div>
                          ))}
                          {!authentikCoverage?.publicHosts.length && <p className="text-xs text-slate-500">Geen NPM public host coverage beschikbaar.</p>}
                        </div>
                      </div>
                      <div className="space-y-3">
                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Recent Events</p>
                          {(authentikEvents?.items || []).slice(0, 4).map(event => (
                            <div key={String(event.id)} className="py-2 border-t border-slate-800/70 first:border-t-0">
                              <p className="text-xs font-bold text-slate-100 truncate">{event.action}</p>
                              <p className="text-[10px] text-slate-500">{event.username || 'unknown'} - {event.clientIp || 'masked'}</p>
                            </div>
                          ))}
                          {!authentikEvents?.items.length && <p className="text-xs text-slate-500">Geen recente events gevonden.</p>}
                        </div>
                        <div className="p-3 rounded-lg bg-rose-500/5 border border-rose-500/20">
                          <p className="text-[10px] text-rose-400 uppercase font-bold mb-2">Security Warnings</p>
                          {(authentikWarnings?.items || []).slice(0, 5).map(warning => (
                            <div key={`${warning.type}-${warning.title}`} className="py-2 border-t border-rose-500/10 first:border-t-0">
                              <p className="text-xs font-bold text-slate-100">{warning.title}</p>
                              <p className="text-[10px] text-slate-500">{warning.severity} - {warning.suggestedAction}</p>
                            </div>
                          ))}
                          {!authentikWarnings?.items.length && <p className="text-xs text-slate-500">Geen Authentik security warnings.</p>}
                          <Link to="/network"><Button size="sm" variant="outline" className="mt-3 bg-slate-950 border-slate-800">Network/Safety</Button></Link>
                        </div>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}

              {app.id === 'tautulli' && (
                <Card className="bg-slate-900/50 border-slate-800">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Tautulli Connector</CardTitle></CardHeader>
                  <CardContent className="space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Connector</p>
                        <StatusChip status={tautulliConnectorStatus} />
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Active Streams</p>
                        <p className="text-xl font-bold text-white">{tautulliStreams?.activeStreams ?? tautulliActivity?.streamCount ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-[10px] text-amber-500 uppercase font-bold mb-1">Transcodes</p>
                        <p className="text-xl font-bold text-amber-400">{tautulliStreams?.transcoding ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Total Plays</p>
                        <p className="text-xl font-bold text-white">{tautulliStats?.totalPlays ?? 0}</p>
                      </div>
                    </div>

                    {tautulliHealth?.status === 'missing_config' && (
                      <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-sm font-bold text-amber-500 mb-2">Tautulli configuratie ontbreekt</p>
                        <div className="flex flex-wrap gap-2 mb-3">
                          {(tautulliHealth.required_env_vars || ['TAUTULLI_URL', 'TAUTULLI_API_KEY']).map(envName => (
                            <span key={envName} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-400 font-mono">{envName}</span>
                          ))}
                        </div>
                        <div className="flex gap-2">
                          <Link to={buildConnectorConfigLink("tautulli")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                          <Link to="/connectors"><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Status</Button></Link>
                        </div>
                      </div>
                    )}

                    {tautulliHealth?.status === 'auth_failed' && (
                      <div className="p-4 rounded-lg bg-rose-500/5 border border-rose-500/20">
                        <p className="text-sm font-bold text-rose-400 mb-1">Tautulli API key rejected</p>
                        <p className="text-xs text-slate-400 mb-3">Controleer `TAUTULLI_API_KEY`; de key wordt niet getoond of gelogd.</p>
                        <Link to={buildConnectorConfigLink("tautulli")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                      </div>
                    )}

                    <div className="grid grid-cols-1 xl:grid-cols-[1fr_320px] gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <div className="flex items-center justify-between gap-3 mb-3">
                          <div>
                            <p className="text-[10px] text-slate-500 uppercase font-bold">Activity</p>
                            <p className="text-[10px] text-slate-500">Read-only; client IPs zijn gemaskeerd.</p>
                          </div>
                          <PolicyBadge decision="allowed" />
                        </div>
                        <div className="space-y-2">
                          {(tautulliActivity?.sessions || []).map(session => (
                            <div key={session.sessionKey} className="grid grid-cols-1 lg:grid-cols-[1fr_120px_120px] gap-3 p-3 rounded border border-slate-800 bg-slate-900/60">
                              <div className="min-w-0">
                                <p className="text-xs font-bold text-slate-100 truncate">{session.title}</p>
                                <p className="text-[10px] text-slate-500">{session.user} - {session.player} - {session.platform} - {session.ipAddress}</p>
                              </div>
                              <span className="text-xs text-slate-400">{session.progress}% {session.state}</span>
                              <span className={cn("text-xs", session.transcodeDecision === 'transcode' ? "text-amber-400" : "text-emerald-400")}>{session.transcodeDecision}</span>
                            </div>
                          ))}
                          {!tautulliActivity?.sessions.length && <p className="text-xs text-slate-500">Geen actieve Tautulli streams.</p>}
                        </div>
                      </div>

                      <div className="space-y-3">
                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Plex Info</p>
                          <p className="text-sm font-bold text-slate-100">{tautulliPlexInfo?.name || tautulliHealth?.plexServerName || 'Plex'}</p>
                          <p className="text-[10px] text-slate-500">{tautulliPlexInfo?.platform || 'unknown'} - {tautulliPlexInfo?.version || 'unknown version'}</p>
                          {tautulliPlexInfo?.machineIdentifier && <p className="text-[10px] text-slate-600 font-mono mt-2">machine {tautulliPlexInfo.machineIdentifier}</p>}
                        </div>
                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Stream Summary</p>
                          <div className="grid grid-cols-2 gap-2 text-xs text-slate-400">
                            <span>Direct play {tautulliStreams?.directPlay ?? 0}</span>
                            <span>Direct stream {tautulliStreams?.directStream ?? 0}</span>
                            <span>Transcode {tautulliStreams?.transcoding ?? 0}</span>
                            <span>{formatTautulliBandwidth(tautulliStreams?.bandwidth)}</span>
                            <span>LAN {tautulliStreams?.lanStreams ?? 0}</span>
                            <span>WAN {tautulliStreams?.wanStreams ?? 0}</span>
                          </div>
                        </div>
                        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Tautulli Status</p>
                          <p className="text-xs text-slate-300">{tautulliStatus?.message || 'status onbekend'}</p>
                          <p className="text-[10px] text-slate-500 mt-1">Version {tautulliHealth?.tautulliVersion || 'unknown'}</p>
                        </div>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <div className="flex items-center justify-between mb-2">
                          <p className="text-[10px] text-slate-500 uppercase font-bold">History</p>
                          <RiskBadge level="medium" />
                        </div>
                        {(tautulliHistory?.items || []).slice(0, 6).map(item => (
                          <div key={item.rowId} className="py-2 border-t border-slate-800/70 first:border-t-0">
                            <p className="text-xs font-bold text-slate-100 truncate">{item.title}</p>
                            <p className="text-[10px] text-slate-500">{item.user} - {item.mediaType} - {formatDuration(item.duration)} - {formatMaybeDate(item.date)}</p>
                          </div>
                        ))}
                      </div>

                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <div className="flex items-center justify-between mb-2">
                          <p className="text-[10px] text-slate-500 uppercase font-bold">Users</p>
                          <PolicyBadge decision="approval_required" />
                        </div>
                        {(tautulliUsers?.items || []).slice(0, 6).map(user => (
                          <div key={user.userId} className="py-2 border-t border-slate-800/70 first:border-t-0">
                            <p className="text-xs font-bold text-slate-100 truncate">{user.friendlyName || user.username}</p>
                            <p className="text-[10px] text-slate-500">{user.plays} plays - {formatDuration(user.duration)} - last {formatMaybeDate(user.lastSeen)}</p>
                          </div>
                        ))}
                      </div>

                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <div className="flex items-center justify-between mb-2">
                          <p className="text-[10px] text-slate-500 uppercase font-bold">Watch Stats</p>
                          <PolicyBadge decision="approval_required" />
                        </div>
                        <p className="text-xs text-slate-400 mb-2">{formatDuration(tautulliStats?.totalDuration)} totaal bekeken</p>
                        {(tautulliStats?.topUsers || []).slice(0, 4).map(user => (
                          <div key={user.name} className="flex items-center justify-between gap-3 py-2 border-t border-slate-800/70 first:border-t-0">
                            <span className="text-xs font-bold text-slate-100 truncate">{user.name}</span>
                            <span className="text-[10px] text-slate-500 shrink-0">{user.plays} plays</span>
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Libraries</p>
                        {(tautulliLibraries?.items || tautulliLibraries?.libraries || []).map(library => (
                          <div key={library.sectionId} className="flex items-center justify-between gap-3 py-2 border-t border-slate-800/70 first:border-t-0">
                            <div className="min-w-0">
                              <p className="text-xs font-bold text-slate-100 truncate">{library.name}</p>
                              <p className="text-[10px] text-slate-500">{library.type} - {library.count} items</p>
                            </div>
                            <span className="text-[10px] text-slate-500 shrink-0">{formatMaybeDate(library.lastAccessed)}</span>
                          </div>
                        ))}
                      </div>

                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Recently Added</p>
                        {(tautulliRecent?.items || []).slice(0, 6).map((item, index) => (
                          <div key={`${item.title}-${index}`} className="flex items-center justify-between gap-3 py-2 border-t border-slate-800/70 first:border-t-0">
                            <div className="min-w-0">
                              <p className="text-xs font-bold text-slate-100 truncate">{item.title}</p>
                              <p className="text-[10px] text-slate-500">{item.library} - {item.mediaType}{item.year ? ` - ${item.year}` : ''}</p>
                            </div>
                            <span className="text-[10px] text-slate-500 shrink-0">{formatMaybeDate(item.addedAt)}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}

              {app.id === 'deluge' && (
                <Card className="bg-slate-900/50 border-slate-800">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Deluge Connector</CardTitle></CardHeader>
                  <CardContent className="space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Connector</p>
                        <StatusChip status={delugeConnectorStatus} />
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Download</p>
                        <p className="text-xl font-bold text-white">{formatRate(delugeSpeeds?.downloadRate ?? delugeSession?.downloadRate)}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Upload</p>
                        <p className="text-xl font-bold text-white">{formatRate(delugeSpeeds?.uploadRate ?? delugeSession?.uploadRate)}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-[10px] text-amber-500 uppercase font-bold mb-1">Stalled</p>
                        <p className="text-xl font-bold text-amber-400">{delugeSession?.stalled ?? delugeStalled?.total ?? 0}</p>
                      </div>
                    </div>

                    {delugeHealth?.status === 'missing_config' && (
                      <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-sm font-bold text-amber-500 mb-2">Deluge configuratie ontbreekt</p>
                        <div className="flex flex-wrap gap-2 mb-3">
                          {(delugeHealth.required_env_vars || ['DELUGE_URL', 'DELUGE_PASSWORD']).map(envName => (
                            <span key={envName} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-400 font-mono">{envName}</span>
                          ))}
                        </div>
                        <div className="flex gap-2">
                          <Link to={buildConnectorConfigLink("deluge")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                          <Link to="/connectors"><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Status</Button></Link>
                        </div>
                      </div>
                    )}

                    {delugeHealth?.status === 'auth_failed' && (
                      <div className="p-4 rounded-lg bg-rose-500/5 border border-rose-500/20">
                        <p className="text-sm font-bold text-rose-400 mb-1">Deluge password rejected or session login failed</p>
                        <p className="text-xs text-slate-400 mb-3">Controleer `DELUGE_PASSWORD`; het wachtwoord wordt niet getoond of gelogd.</p>
                        <Link to={buildConnectorConfigLink("deluge")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                      </div>
                    )}

                    <div className="grid grid-cols-2 md:grid-cols-6 gap-2 text-center">
                      <div className="p-2 rounded bg-slate-950 border border-slate-800"><p className="text-[10px] text-slate-500">Total</p><p className="text-sm font-bold text-slate-100">{delugeSession?.numTorrents ?? 0}</p></div>
                      <div className="p-2 rounded bg-slate-950 border border-slate-800"><p className="text-[10px] text-slate-500">Active</p><p className="text-sm font-bold text-blue-400">{delugeSession?.active ?? 0}</p></div>
                      <div className="p-2 rounded bg-slate-950 border border-slate-800"><p className="text-[10px] text-slate-500">Paused</p><p className="text-sm font-bold text-slate-300">{delugeSession?.paused ?? 0}</p></div>
                      <div className="p-2 rounded bg-slate-950 border border-slate-800"><p className="text-[10px] text-slate-500">Errors</p><p className="text-sm font-bold text-rose-400">{delugeSession?.errors ?? 0}</p></div>
                      <div className="p-2 rounded bg-slate-950 border border-slate-800"><p className="text-[10px] text-slate-500">Web</p><p className="text-sm font-bold text-slate-100">{delugeHealth?.webConnected ? 'yes' : 'no'}</p></div>
                      <div className="p-2 rounded bg-slate-950 border border-slate-800"><p className="text-[10px] text-slate-500">Daemon</p><p className="text-sm font-bold text-slate-100">{delugeHealth?.daemonConnected ? 'yes' : 'no'}</p></div>
                    </div>

                    <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Active downloads</p>
                        {(delugeActive?.items || []).slice(0, 5).map(item => (
                          <div key={item.id} className="py-2 border-t border-slate-800/70 first:border-t-0">
                            <p className="text-xs font-bold text-slate-100 truncate">{item.name}</p>
                            <p className="text-[10px] text-slate-500">{item.progress}% - {formatRate(item.downloadPayloadRate)} - ETA {item.eta}s</p>
                          </div>
                        ))}
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Stalled downloads</p>
                        {(delugeStalled?.items || []).slice(0, 5).map(item => (
                          <div key={item.id} className="py-2 border-t border-slate-800/70 first:border-t-0">
                            <p className="text-xs font-bold text-slate-100 truncate">{item.name}</p>
                            <p className="text-[10px] text-amber-400">{item.error || item.state || 'No speed / queued'}</p>
                            <ActionButton decision="allowed" risk="medium" label={delugeBusy ? "Bezig..." : "Resume"} disabled={delugeBusy} onExecute={() => runDelugeAction('resume', item)} className="mt-2 w-full" />
                          </div>
                        ))}
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Paused downloads</p>
                        {(delugePaused?.items || []).slice(0, 5).map(item => (
                          <div key={item.id} className="py-2 border-t border-slate-800/70 first:border-t-0">
                            <p className="text-xs font-bold text-slate-100 truncate">{item.name}</p>
                            <p className="text-[10px] text-slate-500">{item.trackerHost} - ratio {item.ratio}</p>
                            <ActionButton decision="allowed" risk="medium" label={delugeBusy ? "Bezig..." : "Resume"} disabled={delugeBusy} onExecute={() => runDelugeAction('resume', item)} className="mt-2 w-full" />
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-3">
                      <div className="flex flex-col lg:flex-row gap-2 lg:items-center lg:justify-between">
                        <div className="flex flex-wrap gap-2">
                          {['all', 'active', 'stalled', 'paused', 'completed', 'error'].map(filter => (
                            <Button key={filter} size="sm" variant="outline" onClick={() => setDelugeFilter(filter)} className={cn("bg-slate-950 border-slate-800 capitalize", delugeFilter === filter && "border-blue-500 text-blue-400")}>{filter}</Button>
                          ))}
                        </div>
                        <Input value={delugeSearch} onChange={(event) => setDelugeSearch(event.target.value)} placeholder="Filter torrents..." className="bg-slate-950 border-slate-800 text-slate-200 lg:max-w-xs" />
                      </div>
                      <div className="space-y-2 max-h-80 overflow-y-auto">
                        {visibleDelugeTorrents.map(item => (
                          <div key={item.id} className="grid grid-cols-1 xl:grid-cols-[1fr_110px_120px_180px] gap-3 p-3 rounded border border-slate-800 bg-slate-900/60">
                            <div className="min-w-0">
                              <p className="text-xs font-bold text-slate-100 truncate">{item.name}</p>
                              <p className="text-[10px] text-slate-500">{item.trackerHost || 'unknown tracker'} - {item.category || 'no label'} - {item.savePath}</p>
                            </div>
                            <StatusChip status={item.state.toLowerCase() === 'error' ? 'failed' : item.stalled ? 'warning' : item.active ? 'running' : item.paused ? 'stopped' : 'healthy'} />
                            <p className="text-xs text-slate-400">{item.progress}% - ratio {item.ratio}</p>
                            <div className="flex gap-2">
                              <ActionButton decision="allowed" risk="medium" label="Pause" disabled={delugeBusy || item.paused} onExecute={() => runDelugeAction('pause', item)} className="flex-1" />
                              <ActionButton decision="allowed" risk="medium" label="Resume" disabled={delugeBusy || item.active} onExecute={() => runDelugeAction('resume', item)} className="flex-1" />
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="flex flex-col md:flex-row gap-2">
                      <ActionButton decision="approval_required" risk="high" label="Pause All" disabled={delugeBusy} onRequestApproval={() => runDelugeAction('pause_all')} className="flex-1" />
                      <ActionButton decision="approval_required" risk="high" label="Resume All" disabled={delugeBusy} onRequestApproval={() => runDelugeAction('resume_all')} className="flex-1" />
                    </div>
                    {delugeActionResult && (
                      <ConnectorActionResultNotice
                        result={delugeActionResult}
                        copy={{
                          connectorId: "deluge",
                          connectorLabel: "Deluge",
                          success: "Deluge actie uitgevoerd.",
                          approval: "Deluge approval aangevraagd.",
                          failure: "Deluge actie vereist aandacht.",
                        }}
                      />
                    )}
                  </CardContent>
                </Card>
              )}

              {app.id === 'radarr' && (
                <Card className="bg-slate-900/50 border-slate-800">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Radarr Connector</CardTitle></CardHeader>
                  <CardContent className="space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Connector</p>
                        <StatusChip status={connectorPanelStatus(radarrHealth?.status)} />
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Queue</p>
                        <p className="text-xl font-bold text-white">{radarrQueue?.total ?? 0}</p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Wanted</p>
                        <p className="text-xl font-bold text-white">{radarrWanted?.total ?? 0}</p>
                      </div>
                    </div>

                    {radarrHealth?.status === 'missing_config' && (
                      <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20">
                        <p className="text-sm font-bold text-amber-500 mb-2">Radarr configuratie ontbreekt</p>
                        <div className="flex flex-wrap gap-2 mb-3">
                          {(radarrHealth.required_env_vars || ['RADARR_URL', 'RADARR_API_KEY']).map(envName => (
                            <span key={envName} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-400 font-mono">{envName}</span>
                          ))}
                        </div>
                        <div className="flex gap-2">
                          <Link to={buildConnectorConfigLink("radarr")}><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Wijzig configuratie</Button></Link>
                          <Link to="/connectors"><Button size="sm" variant="outline" className="bg-slate-950 border-slate-800">Status</Button></Link>
                        </div>
                      </div>
                    )}

                    <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
                      <div className="space-y-3">
                        <div className="flex gap-2">
                          <Input
                            value={radarrSearch}
                            onChange={(event) => setRadarrSearch(event.target.value)}
                            placeholder="Zoek film op titel..."
                            className="bg-slate-950 border-slate-800 text-slate-200"
                          />
                          <Button onClick={searchRadarr} disabled={radarrBusy || !radarrSearch.trim()} variant="outline" className="bg-slate-950 border-slate-800">
                            <Search className="w-4 h-4" />
                          </Button>
                        </div>
                        <div className="space-y-2 max-h-72 overflow-y-auto">
                          {radarrResults.map(result => (
                            <button
                              key={`${result.tmdbId}-${result.title}`}
                              onClick={() => setSelectedMovie(result)}
                              className={cn(
                                "w-full text-left p-3 rounded-lg border transition-colors",
                                selectedMovie?.tmdbId === result.tmdbId ? "bg-blue-500/10 border-blue-500/30" : "bg-slate-950 border-slate-800 hover:border-slate-700"
                              )}
                            >
                              <div className="flex items-center justify-between gap-3">
                                <div>
                                  <p className="text-xs font-bold text-slate-100">{result.title} <span className="text-slate-500">({result.year || 'n/a'})</span></p>
                                  <p className="text-[10px] text-slate-500 line-clamp-2">{result.overview || 'Geen omschrijving.'}</p>
                                </div>
                                {result.existing && <StatusChip status="warning" />}
                              </div>
                            </button>
                          ))}
                        </div>
                      </div>

                      <div className="space-y-3">
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                          <div className="space-y-1">
                            <Label className="text-[10px] uppercase text-slate-500 font-bold">Root folder</Label>
                            <Input value={radarrRootFolder} onChange={(event) => setRadarrRootFolder(event.target.value)} placeholder="/movies" className="bg-slate-950 border-slate-800 text-slate-200" />
                          </div>
                          <div className="space-y-1">
                            <Label className="text-[10px] uppercase text-slate-500 font-bold">Quality profile</Label>
                            <Input value={radarrQualityProfile} onChange={(event) => setRadarrQualityProfile(event.target.value)} placeholder="1" className="bg-slate-950 border-slate-800 text-slate-200" />
                          </div>
                          <div className="space-y-1 md:col-span-2">
                            <Label className="text-[10px] uppercase text-slate-500 font-bold">Minimum availability</Label>
                            <Input value={radarrMinimumAvailability} onChange={(event) => setRadarrMinimumAvailability(event.target.value)} placeholder="released" className="bg-slate-950 border-slate-800 text-slate-200" />
                          </div>
                        </div>
                        <div className="flex flex-wrap gap-4 p-3 rounded-lg bg-slate-950 border border-slate-800">
                          <label className="flex items-center gap-2 text-xs text-slate-300">
                            <Checkbox checked={radarrMonitored} onCheckedChange={(checked) => setRadarrMonitored(checked === true)} />
                            Monitored
                          </label>
                          <label className="flex items-center gap-2 text-xs text-slate-300">
                            <Checkbox checked={radarrSearchOnAdd} onCheckedChange={(checked) => setRadarrSearchOnAdd(checked === true)} />
                            Search on add
                          </label>
                        </div>
                        <div className="flex gap-2">
                          {radarrPreflight && (
                            <ActionImpactDrawer
                              action="radarr.add_movie"
                              target="radarr"
                              risk={radarrPreflight.risk}
                              policy={radarrPreflight.policyDecision}
                              affectedApps={radarrPreflight.affectedApps}
                              plan={radarrPreflight.preChecks}
                              postChecks={radarrPreflight.postChecks}
                            />
                          )}
                          <ActionButton
                            decision={radarrPreflight?.policyDecision || 'allowed'}
                            risk={radarrPreflight?.risk || 'low'}
                            label={radarrBusy ? "Bezig..." : "Add Movie"}
                            disabled={radarrBusy || !selectedMovie || radarrHealth?.status === 'missing_config'}
                            onExecute={addSelectedRadarrMovie}
                            className="flex-1"
                          />
                        </div>
                        {radarrAddDisabledReason && (
                          <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-xs text-slate-400">
                            {radarrAddDisabledReason}
                            {radarrHealth?.status === 'missing_config' && (
                              <Link to={buildConnectorConfigLink("radarr")} className="ml-2 font-bold text-blue-300 hover:text-blue-200">
                                Open Radarr setup
                              </Link>
                            )}
                          </div>
                        )}
                        {radarrActionResult && (
                          <ConnectorActionResultNotice
                            result={radarrActionResult}
                            copy={{
                              connectorId: "radarr",
                              connectorLabel: "Radarr",
                              success: "Film toegevoegd aan Radarr.",
                              approval: "Radarr approval aangevraagd.",
                              failure: "Radarr actie mislukt.",
                            }}
                          />
                        )}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Queue</p>
                        <div className="grid grid-cols-4 gap-2 text-center mb-3">
                          <span className="text-[10px] text-blue-400">Active {radarrQueue?.downloading ?? 0}</span>
                          <span className="text-[10px] text-slate-400">Queued {radarrQueue?.queued ?? 0}</span>
                          <span className="text-[10px] text-rose-400">Failed {radarrQueue?.failed ?? 0}</span>
                          <span className="text-[10px] text-amber-400">Stalled {radarrQueue?.stalled ?? 0}</span>
                        </div>
                        {(radarrQueue?.items || []).slice(0, 4).map(item => (
                          <p key={`${item.id}-${item.title}`} className="text-[10px] text-slate-500 truncate">{item.title}</p>
                        ))}
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                        <p className="text-[10px] text-slate-500 uppercase font-bold mb-2">Wanted / Missing</p>
                        {(radarrWanted?.items || []).slice(0, 5).map((item, index) => (
                          <p key={index} className="text-[10px] text-slate-500 truncate">
                            {String(item.title || 'Missing movie')}
                          </p>
                        ))}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              )}
            </div>

            <div className="space-y-6">
              <Card className="bg-slate-900/50 border-slate-800">
                <CardHeader>
                  <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">App Status</CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="flex justify-between items-center">
                    <span className="text-xs text-slate-500">Criticality</span>
                    <RiskBadge level={app.criticality} />
                  </div>
                  <div className="flex justify-between items-center">
                    <span className="text-xs text-slate-500">Protected</span>
                    <span className={cn("text-xs font-bold", app.protected ? "text-amber-500" : "text-slate-400")}>{app.protected ? 'YES' : 'NO'}</span>
                  </div>
                  <div className="flex justify-between items-center">
                    <span className="text-xs text-slate-500">Voice Enabled</span>
                    <span className={cn("text-xs font-bold", app.voiceEnabled ? "text-blue-500" : "text-slate-400")}>{app.voiceEnabled ? 'YES' : 'NO'}</span>
                  </div>
                  <AppMetadataEditor app={app} onSaved={setApp} />
                </CardContent>
              </Card>

              <Card className="bg-slate-900/50 border-slate-800">
                <CardHeader>
                  <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Containers</CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  {containers.map(c => (
                    <div key={c.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                      <div className="flex justify-between items-center mb-2">
                        <span className="text-xs font-bold text-slate-200">{c.name}</span>
                        <StatusChip status={c.health} className="scale-75 origin-right" />
                      </div>
                      <div className="grid grid-cols-2 gap-2 text-[10px] text-slate-500">
                        <div className="flex items-center gap-1"><Cpu className="w-3 h-3" /> {c.cpu}</div>
                        <div className="flex items-center gap-1"><HardDrive className="w-3 h-3" /> {c.ram}</div>
                      </div>
                    </div>
                  ))}
                </CardContent>
              </Card>
            </div>
          </div>
        </TabsContent>

        <TabsContent value="actions" className="space-y-6">
          <AppDetailActionPanel app={app} lifecycleBusy={lifecycleBusy} onRestart={restartCurrentApp} onRequestRestartApproval={requestRestartApproval} />
        </TabsContent>

        <TabsContent value="logs">
          <Card className="bg-slate-900/50 border-slate-800">
            <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Live Container Logs</CardTitle>
                <p className="mt-1 text-xs text-slate-500">{primaryContainer ? primaryContainer.name : 'Geen container gekoppeld'}</p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  onClick={loadAppContainerLogs}
                  disabled={!primaryContainer || appLogsLoading}
                  variant="ghost"
                  size="sm"
                  className="h-7 text-[10px] uppercase font-bold text-slate-300"
                >
                  <RefreshCw className={cn("mr-2 h-3 w-3", appLogsLoading && "animate-spin")} />
                  Refresh
                </Button>
                <Button
                  onClick={downloadAppContainerLogs}
                  disabled={!appLogs.length}
                  title={appLogs.length ? "Download geredigeerde logregels" : "Laad eerst logs"}
                  variant="ghost"
                  size="sm"
                  className="h-7 text-[10px] uppercase font-bold text-slate-300 disabled:text-slate-600"
                >
                  <Download className="mr-2 h-3 w-3" />
                  Download
                </Button>
                <Button disabled title="Live log clearing is niet beschikbaar in AppOps V1" variant="ghost" size="sm" className="h-7 cursor-not-allowed text-[10px] uppercase font-bold text-slate-600">Clear</Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="bg-slate-950 rounded-lg p-4 font-mono text-[11px] text-slate-400 h-[400px] overflow-y-auto scrollbar-hide border border-slate-800">
                {appLogsLoading && <p className="text-blue-300">Logs laden...</p>}
                {appLogsError && (
                  <p className="mb-3 rounded border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-rose-200">{appLogsError}</p>
                )}
                {!appLogsLoading && !appLogs.length && !appLogsError && (
                  <p className="text-slate-500">Klik Refresh om recente, geredigeerde containerlogs te laden.</p>
                )}
                {appLogs.map((line, index) => (
                  <p key={`${primaryContainer?.id || app.id}-log-${index}`} className={cn(
                    "mb-1 whitespace-pre-wrap break-words",
                    /error|fatal|exception|traceback/i.test(line) ? "text-rose-300" : "text-slate-400"
                  )}>
                    {line}
                  </p>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="connector">
          <Card className="bg-slate-900/50 border-slate-800">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Connector Status</CardTitle></CardHeader>
            <CardContent className="space-y-6">
              <div className="flex items-center justify-between p-4 rounded-lg bg-slate-950 border border-slate-800">
                <div className="flex items-center gap-4">
                  <div className={cn(
                    "w-10 h-10 rounded-lg flex items-center justify-center",
                    appConnector?.status === 'connected' ? "bg-emerald-500/10 text-emerald-500" : "bg-rose-500/10 text-rose-500"
                  )}>
                    <Unplug className="w-6 h-6" />
                  </div>
                  <div>
                    <p className="text-sm font-bold text-white">{appConnector?.name || 'Portainer'}</p>
                    <p className="text-[10px] text-slate-500 uppercase font-bold">{appConnector?.type || 'Infrastructure'}</p>
                  </div>
                </div>
                <StatusChip status={appConnector?.status || 'healthy'} />
              </div>
              <div className="space-y-2">
                <p className="text-[10px] font-bold text-slate-500 uppercase tracking-widest">Capabilities used by {app.name}</p>
                <div className="flex flex-wrap gap-2">
                  {appConnector?.capabilities.map(cap => (
                    <span key={cap} className="px-2 py-1 rounded bg-slate-950 border border-slate-800 text-[10px] text-slate-400">{cap}</span>
                  ))}
                </div>
              </div>
              <Button asChild variant="outline" className="w-full bg-slate-950 border-slate-800 text-slate-300">
                <Link to="/connectors">
                  <RefreshCw className="w-4 h-4 mr-2" /> Test via Connectors
                </Link>
              </Button>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="playbooks">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {playbooks.map(pb => (
              <Card key={pb.id} className="bg-slate-900/50 border-slate-800">
                <CardHeader>
                  <CardTitle className="text-sm font-bold text-white flex items-center justify-between">
                    {pb.name}
                    <RiskBadge level={pb.risk} />
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-xs text-slate-400 mb-4">{pb.description}</p>
                  <div className="flex flex-wrap gap-2">
                    {pb.allowedSources.map(source => (
                      <Badge key={`${pb.id}-${source}`} variant="outline" className="border-slate-700 text-slate-300">{source}</Badge>
                    ))}
                    <Badge variant="outline" className="border-amber-500/30 bg-amber-500/10 text-amber-200">
                      Execution via policy flow
                    </Badge>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>

        <TabsContent value="policies">
          <Card className="bg-slate-900/50 border-slate-800">
            <CardContent className="p-0 overflow-x-auto">
              <table className="w-full text-left border-collapse min-w-[600px]">
                <thead>
                  <tr className="bg-slate-950 border-b border-slate-800">
                    <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">Actie</th>
                    <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">Voice</th>
                    <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">Manual</th>
                    <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">Reden</th>
                  </tr>
                </thead>
                <tbody>
                  {policies.map(p => (
                    <tr key={p.id} className="border-b border-slate-800">
                      <td className="px-6 py-4 text-xs font-bold text-slate-200 uppercase">{p.action}</td>
                      <td className="px-6 py-4"><PolicyBadge decision={p.voice} /></td>
                      <td className="px-6 py-4"><PolicyBadge decision={p.manual} /></td>
                      <td className="px-6 py-4 text-[10px] text-slate-400 italic">{p.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="audit">
          <Card className="bg-slate-900/50 border-slate-800">
            <CardContent className="p-0">
              <div className="space-y-0">
                {audit.map(event => (
                  <div key={event.id} className="px-6 py-4 border-b border-slate-800 flex items-center justify-between hover:bg-slate-900/50 transition-colors">
                    <div className="flex items-center gap-4">
                      <div className={cn(
                        "w-8 h-8 rounded-full flex items-center justify-center",
                        event.result === 'success' ? "bg-emerald-500/10 text-emerald-500" : "bg-rose-500/10 text-rose-500"
                      )}>
                        <History className="w-4 h-4" />
                      </div>
                      <div>
                        <p className="text-sm font-bold text-slate-200">{event.action}</p>
                        <p className="text-[10px] text-slate-500 uppercase">{event.user} via {event.source} • {new Date(event.time).toLocaleString()}</p>
                      </div>
                    </div>
                    <StatusChip status={event.result} className="scale-90" />
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
};

export default AppDetail;
