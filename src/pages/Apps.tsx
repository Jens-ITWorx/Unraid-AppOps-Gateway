import { useEffect, useState } from "react";
import { appopsClient } from "@/api/appopsClient";
import { App, SetupStatus } from "@/types/appops";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { StatusChip } from "@/components/StatusChip";
import { RiskBadge } from "@/components/RiskBadge";
import { ActionButton } from "@/components/PolicyAction";
import { cn } from "@/lib/utils";
import { buildAppFocusSummary, filterAppsByFocus, type AppFocusFilter } from "@/lib/appFocusView";
import { buildAppCategoryFilters, buildAppInventoryReviewSignal, DEFAULT_APP_CATALOG_FILTER, filterCanonicalAppsForCatalog, type AppInventoryReviewSignal } from "@/lib/appCatalogView";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { Box, Mic, ExternalLink, Filter, Search, LayoutGrid, List, Lock, AlertCircle, Shield, Database, Server, Activity, Unplug } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Link } from "react-router-dom";
import { showError, showSuccess } from "@/utils/toast";
import { formatOperatorError } from "@/lib/operatorError";

const Apps = () => {
  const pageSize = 24;
  const [apps, setApps] = useState<App[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [view, setView] = useState<'grid' | 'list'>('list');
  const [filter, setFilter] = useState<string>(DEFAULT_APP_CATALOG_FILTER);
  const [setupStatus, setSetupStatus] = useState<SetupStatus | null>(null);
  const [busyAppId, setBusyAppId] = useState<string | null>(null);
  const [inventoryReview, setInventoryReview] = useState<AppInventoryReviewSignal>({
    total: 0,
    actionable: 0,
    unknown: 0,
    changed: 0,
    protected: 0,
  });
  const [inventoryReviewError, setInventoryReviewError] = useState<string | null>(null);
  const [appsError, setAppsError] = useState<string | null>(null);
  const [page, setPage] = useState(1);

  useEffect(() => {
    let mounted = true;

    const load = async () => {
      const appsPromise = appopsClient.getApps(false)
        .then(value => {
          if (!mounted) return;
          setApps(filterCanonicalAppsForCatalog(value));
          setAppsError(null);
        })
        .catch(reason => {
          if (!mounted) return;
          const message = formatOperatorError(reason, "Apps laden mislukt.");
          setAppsError(message);
          showError(message);
        })
        .finally(() => {
          if (mounted) setLoading(false);
        });

      const setupPromise = appopsClient.getSetupStatus()
        .then(value => {
          if (mounted) setSetupStatus(value);
        })
        .catch(() => undefined);

      const inventoryPromise = appopsClient.getDiscoveredContainers()
        .then(value => {
          if (!mounted) return;
          setInventoryReview(buildAppInventoryReviewSignal(value));
          setInventoryReviewError(null);
        })
        .catch(() => {
          if (mounted) setInventoryReviewError("Inventory reviewcontext tijdelijk niet beschikbaar.");
        });

      await Promise.allSettled([appsPromise, setupPromise, inventoryPromise]);
    };

    void load();
    return () => {
      mounted = false;
    };
  }, []);

  useEffect(() => {
    setPage(1);
  }, [filter, search, view]);

  const appFocus = buildAppFocusSummary(apps);
  const focusFilterIds = new Set<AppFocusFilter>([
    "all",
    "attention",
    "healthy_connected",
    "needs_review",
    "unknown",
    "missing_config",
    "no_connector",
    "unhealthy",
  ]);
  const focusFilteredApps = focusFilterIds.has(filter as AppFocusFilter)
    ? filterAppsByFocus(apps, filter as AppFocusFilter)
    : apps;
  const filteredApps = focusFilteredApps.filter(a => {
    const matchesSearch = [a.name, a.category, a.app_type, a.primary_container, a.connector_type, a.policy_profile].filter(Boolean).join(" ").toLowerCase().includes(search.toLowerCase());
    if (!matchesSearch) return false;
    if (focusFilterIds.has(filter as AppFocusFilter)) return true;
    if (filter === 'all') return matchesSearch;
    if (filter === 'unhealthy') return matchesSearch && a.status === 'unhealthy';
    if (filter === 'critical') return matchesSearch && a.criticality === 'critical';
    if (filter === 'missing_config') return matchesSearch && a.connectorStatus === 'missing_config';
    if (filter === 'voice-enabled') return matchesSearch && a.voiceEnabled;
    if (filter === 'managed') return matchesSearch && (!a.discoveryStatus || a.discoveryStatus === 'managed');
    if (filter === 'discovered') return matchesSearch && a.discoveryStatus === 'discovered';
    if (filter === 'unmapped') return matchesSearch && a.discoveryStatus === 'unmapped';
    if (filter === 'unknown') return matchesSearch && (a.app_type === 'unknown' || a.suggestedAppId === 'unknown');
    if (filter === 'ignored') return matchesSearch && a.discoveryStatus === 'ignored';
    if (filter === 'missing') return matchesSearch && a.discoveryStatus === 'missing';
    if (filter === 'changed') return matchesSearch && a.discoveryStatus === 'changed';
    if (filter === 'protected') return matchesSearch && a.protected;
    if (filter === 'connector_available') return matchesSearch && !!a.connector_type && a.connector_type !== 'none';
    if (filter === 'connector_missing_config') return matchesSearch && (a.connectorStatus === 'missing_config' || a.connector_status === 'missing_config');
    if (filter === 'no_connector') return matchesSearch && (!a.connector_type || a.connector_type === 'none' || a.connectorStatus === 'disconnected');
    if (filter === 'generic') return matchesSearch && (a.policy_profile === 'generic_unknown' || a.app_type === 'unknown');
    return matchesSearch && a.category.toLowerCase() === filter.toLowerCase();
  });

  const categories = buildAppCategoryFilters(apps);
  const pageCount = Math.max(1, Math.ceil(filteredApps.length / pageSize));
  const visiblePage = Math.min(page, pageCount);
  const visibleApps = filteredApps.slice((visiblePage - 1) * pageSize, visiblePage * pageSize);
  const portainerReady = setupStatus?.steps.find(step => step.id === 'portainer')?.status === 'complete';

  const restartApp = async (app: App) => {
    if (busyAppId) return;
    setBusyAppId(app.id);
    try {
      const result = await appopsClient.restartContainer(app.id);
      if (result.success) showSuccess(result.message || `${app.name} restart gestart.`);
      else showError(result.message || `${app.name} restart vereist aandacht.`);
    } catch (error) {
      showError(formatOperatorError(error, `${app.name} restart mislukt.`));
    } finally {
      setBusyAppId(null);
    }
  };

  const requestRestartApproval = async (app: App) => {
    if (busyAppId) return;
    setBusyAppId(app.id);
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
      if (result.success) showSuccess(result.message || `Approval aangevraagd voor ${app.name}.`);
      else showError(result.message || `Approval aanvragen mislukt voor ${app.name}.`);
    } catch (error) {
      showError(formatOperatorError(error, `Approval aanvragen mislukt voor ${app.name}.`));
    } finally {
      setBusyAppId(null);
    }
  };

  const renderRestartButton = (app: App, className = "") => (
    portainerReady ? (
      <ActionButton
        decision={app.protected ? 'approval_required' : 'allowed'}
        risk={app.criticality}
        label={busyAppId === app.id ? "Bezig..." : "Restart"}
        size="sm"
        disabled={busyAppId !== null}
        onExecute={() => restartApp(app)}
        onRequestApproval={() => requestRestartApproval(app)}
        className={cn("text-[10px]", className)}
      />
    ) : (
      <Button disabled size="sm" variant="outline" className={cn("cursor-not-allowed border-slate-800 bg-slate-950 text-[10px] text-slate-500", className)} title="Portainer endpoint moet eerst slagen in Setup">
        <Lock className="mr-2 h-3 w-3" /> Setup
      </Button>
    )
  );

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("apps")} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Centrale servicecatalogus</p>
          <h2>Applicaties</h2>
          <p className="mt-1 text-sm text-slate-400">Live apps, bindings, policies en health-evidence in één operationele catalogus.</p>
        </div>
        <div className="flex w-full flex-col gap-3 sm:flex-row xl:w-auto">
          <div className="flex rounded-md border border-slate-800 bg-slate-950 p-1" role="group" aria-label="Weergave">
            <Button 
              variant="ghost" 
              size="icon" 
              className={cn("h-8 w-8", view === 'grid' && "bg-slate-800 text-blue-400")}
              onClick={() => setView('grid')}
              aria-label="Rasterweergave"
              title="Rasterweergave"
            >
              <LayoutGrid className="w-4 h-4" />
            </Button>
            <Button 
              variant="ghost" 
              size="icon" 
              className={cn("h-8 w-8", view === 'list' && "bg-slate-800 text-blue-400")}
              onClick={() => setView('list')}
              aria-label="Lijstweergave"
              title="Lijstweergave"
            >
              <List className="w-4 h-4" />
            </Button>
          </div>
          <div className="relative w-full sm:w-64">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
            <Input 
              aria-label="Apps zoeken"
              placeholder="Zoek apps..." 
              className="pl-10 bg-slate-900 border-slate-800 text-slate-200"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
        </div>
      </div>

      <div className="grid overflow-hidden rounded-md border border-slate-800 bg-slate-900 sm:grid-cols-2 xl:grid-cols-4">
        {[
          { id: "attention", label: "Aandacht", value: appFocus.attention, helper: "Review, onbekend, configuratie of gezondheid", tone: "amber" },
          { id: "healthy_connected", label: "Klaar", value: appFocus.healthyConnected, helper: "Gezond en connector verbonden", tone: "emerald" },
          { id: "unknown", label: "Onbekend", value: appFocus.unknown, helper: "Normaliseren via Inventory of appdetail", tone: "slate" },
          { id: "missing_config", label: "Configuratie", value: appFocus.missingConfig, helper: "Connectorconfiguratie is onvolledig", tone: "rose" },
        ].map(item => (
          <button
            key={item.id}
            type="button"
            onClick={() => setFilter(item.id)}
            className={cn(
              "relative min-h-24 border-b border-slate-800 p-4 text-left transition-colors hover:bg-slate-800 sm:border-r xl:border-b-0",
              filter === item.id ? "bg-blue-500/5 before:absolute before:inset-x-0 before:bottom-0 before:h-0.5 before:bg-blue-500" : "bg-slate-900"
            )}
          >
            <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">{item.label}</p>
            <p className={cn(
              "mt-2 text-2xl font-black",
              item.tone === "emerald" ? "text-emerald-300" :
                item.tone === "rose" ? "text-rose-300" :
                  item.tone === "amber" ? "text-amber-300" : "text-slate-200"
            )}>{item.value}</p>
            <p className="mt-1 text-xs text-slate-500">{item.helper}</p>
          </button>
        ))}
      </div>

      <div className="app-toolbar">
        <Button 
          variant="outline" 
          size="sm"
          className={cn("bg-slate-900 border-slate-800 text-slate-400", filter === 'attention' && "border-amber-500/50 text-amber-300 bg-amber-500/5")}
          onClick={() => setFilter('attention')}
        >
          <AlertCircle className="mr-2 h-3 w-3" /> Aandacht ({appFocus.attention})
        </Button>
        <Button 
          variant="outline" 
          size="sm"
          className={cn("bg-slate-900 border-slate-800 text-slate-400", filter === 'all' && "border-blue-500/50 text-blue-400 bg-blue-500/5")}
          onClick={() => setFilter('all')}
        >
          Alle Apps ({appFocus.total})
        </Button>
        <Button 
          variant="outline" 
          size="sm"
          className={cn("bg-slate-900 border-slate-800 text-slate-400", filter === 'healthy_connected' && "border-emerald-500/50 text-emerald-300 bg-emerald-500/5")}
          onClick={() => setFilter('healthy_connected')}
        >
          Klaar ({appFocus.healthyConnected})
        </Button>
        {[
          ['managed', 'Beheerd'],
          ['unknown', 'Onbekend'],
          ['protected', 'Beschermd'],
          ['connector_available', 'Connector beschikbaar'],
          ['connector_missing_config', 'Connectorconfig ontbreekt'],
          ['no_connector', 'Geen connector'],
        ].map(([id, label]) => (
          <Button
            key={id}
            variant="outline"
            size="sm"
            className={cn("bg-slate-900 border-slate-800 text-slate-400", filter === id && "border-blue-500/50 text-blue-400 bg-blue-500/5")}
            onClick={() => setFilter(id)}
          >
            {label}
          </Button>
        ))}
        <Button 
          variant="outline" 
          size="sm"
          className={cn("bg-slate-900 border-slate-800 text-slate-400", filter === 'unhealthy' && "border-rose-500/50 text-rose-400 bg-rose-500/5")}
          onClick={() => setFilter('unhealthy')}
        >
          <AlertCircle className="w-3 h-3 mr-2" /> Ongezond ({appFocus.unhealthy})
        </Button>
        <Button 
          variant="outline" 
          size="sm"
          className={cn("bg-slate-900 border-slate-800 text-slate-400", filter === 'critical' && "border-amber-500/50 text-amber-400 bg-amber-500/5")}
          onClick={() => setFilter('critical')}
        >
          <Shield className="w-3 h-3 mr-2" /> Kritiek
        </Button>
        <Button 
          variant="outline" 
          size="sm"
          className={cn("bg-slate-900 border-slate-800 text-slate-400", filter === 'missing_config' && "border-rose-500/50 text-rose-400 bg-rose-500/5")}
          onClick={() => setFilter('missing_config')}
        >
          <Unplug className="w-3 h-3 mr-2" /> Configuratie ontbreekt ({appFocus.missingConfig})
        </Button>
        {categories.map(cat => (
          <Button 
            key={cat}
            variant="outline" 
            size="sm"
            className={cn("bg-slate-900 border-slate-800 text-slate-400", filter === cat && "border-blue-500/50 text-blue-400 bg-blue-500/5")}
            onClick={() => setFilter(cat)}
          >
            {cat}
          </Button>
        ))}
      </div>

      {setupStatus && !setupStatus.liveReady && setupStatus.summary.containersDiscovered === 0 && (
        <Card className="bg-blue-500/5 border-blue-500/20">
          <CardContent className="p-4 text-sm text-blue-200">
            Nog geen Portainer discovery run gevonden. Verbind Portainer en draai discovery om live apps te reviewen.
            <Link to="/setup" className="ml-2 font-bold text-blue-100 underline">Open Setup</Link>
          </CardContent>
        </Card>
      )}

      {(inventoryReview.actionable > 0 || inventoryReviewError) && (
        <Card className="border-amber-500/20 bg-amber-500/5">
          <CardContent className="flex flex-col gap-3 p-4 text-sm text-amber-100 md:flex-row md:items-center md:justify-between">
            <div>
              <p className="font-bold">Inventory review staat apart van de live app-catalogus.</p>
              <p className="mt-1 text-xs leading-5 text-amber-100/75">
                {inventoryReviewError
                  ? inventoryReviewError
                  : `${inventoryReview.actionable} discovery-items vragen review (${inventoryReview.unknown} unknown, ${inventoryReview.changed} changed, ${inventoryReview.protected} protected). Apps toont alleen canonical live apps.`}
              </p>
            </div>
            <Button asChild variant="outline" size="sm" className="border-amber-500/25 bg-slate-950 text-amber-100">
              <Link to="/inventory">Open Inventory review</Link>
            </Button>
          </CardContent>
        </Card>
      )}

      {filteredApps.length === 0 ? (
        <div className="app-empty-state">
          <div className="max-w-xl">
            <Box className="mx-auto h-6 w-6 text-slate-500" />
            <h3 className="mt-3 text-base text-slate-200">
              {appsError ? "Live appcatalogus niet beschikbaar" : apps.length === 0 ? "Nog geen canonical apps" : "Geen apps voor deze selectie"}
            </h3>
            <p className="mt-2 text-sm leading-6 text-slate-500">
              {appsError
                ? "De live backendbron kon niet worden gelezen. Controleer Setup en de runtimeverbinding voordat je apps beheert."
                : apps.length === 0
                  ? "Draai discovery en review de gevonden containers om de operationele catalogus op te bouwen."
                  : "Pas de zoekopdracht of focusfilters aan om andere live apps te tonen."}
            </p>
            <div className="mt-4 flex flex-wrap justify-center gap-2">
              {apps.length > 0 && (
                <Button type="button" variant="outline" onClick={() => { setSearch(""); setFilter("all"); }}>
                  Wis filters
                </Button>
              )}
              <Button asChild variant="outline">
                <Link to="/inventory">Open Inventory</Link>
              </Button>
              <Button asChild>
                <Link to="/setup">Open Setup</Link>
              </Button>
            </div>
          </div>
        </div>
      ) : view === 'grid' ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-4">
          {visibleApps.map(app => (
            <Card key={app.id} className="[content-visibility:auto] [contain-intrinsic-size:420px] bg-slate-900/50 border-slate-800 hover:border-blue-500/50 transition-all group overflow-hidden">
              <CardContent className="p-0">
                <div className="p-6">
                  <div className="mb-4 flex min-w-0 flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                    <div className="flex min-w-0 items-center gap-3">
                      <div className="w-12 h-12 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-center group-hover:border-blue-500/30 transition-colors">
                        <Box className="w-6 h-6 text-blue-500" />
                      </div>
                      <div className="min-w-0">
                        <div className="flex min-w-0 items-center gap-2">
                          <Link to={`/apps/${app.id}`} className="truncate font-bold text-slate-100 transition-colors hover:text-blue-400">{app.name}</Link>
                          {app.protected && <Lock className="w-3 h-3 text-amber-500" />}
                        </div>
                        <p className="text-[10px] text-slate-500 uppercase font-bold tracking-widest">{app.category}</p>
                        {app.discoveryStatus && (
                          <p className="text-[9px] text-blue-400 uppercase font-bold tracking-widest mt-1">
                            {app.source || app.discoverySource || 'inventory'} - {app.discoveryStatus}
                          </p>
                        )}
                      </div>
                    </div>
                    <div className="flex shrink-0 flex-row items-center gap-2 sm:flex-col sm:items-end">
                      <StatusChip status={app.status} />
                      <RiskBadge level={app.criticality} />
                    </div>
                  </div>

                  <div className="mb-5 grid grid-cols-2 gap-4 border-y border-slate-800 py-3">
                    <div>
                      <p className="text-[9px] text-slate-500 uppercase font-bold mb-1">Connector</p>
                      <div className="flex items-center gap-1.5">
                        <div className={cn(
                          "w-1.5 h-1.5 rounded-full", 
                          app.connectorStatus === 'connected' ? "bg-emerald-500" : app.connectorStatus === 'missing_config' ? "bg-amber-500" : "bg-rose-500"
                        )} />
                        <span className="text-[10px] text-slate-300 capitalize">{(app.connector_type || app.connectorStatus).replace('_', ' ')}</span>
                      </div>
                    </div>
                    <div>
                      <p className="text-[9px] text-slate-500 uppercase font-bold mb-1">Policy</p>
                      <div className="flex items-center gap-1.5">
                        <Mic className={cn("w-3 h-3", app.voiceEnabled ? "text-blue-500" : "text-slate-600")} />
                        <span className="text-[10px] text-slate-300">{app.policy_profile || (app.voiceEnabled ? 'voice enabled' : 'voice disabled')}</span>
                      </div>
                    </div>
                  </div>

                  {(app.primary_container || app.discovery_confidence !== undefined) && (
                    <div className="mb-4 grid grid-cols-2 gap-2 text-[10px]">
                      <div className="border-r border-slate-800 pr-2">
                        <p className="text-slate-500 uppercase font-bold mb-1">Primary container</p>
                        <p className="truncate text-slate-300">{app.primary_container || app.containerId || 'n/a'}</p>
                      </div>
                      <div className="pl-2">
                        <p className="text-slate-500 uppercase font-bold mb-1">Confidence</p>
                        <p className="text-slate-300">{Math.round((app.discovery_confidence ?? 1) * 100)}%</p>
                      </div>
                    </div>
                  )}

                  {app.needsReview && (
                    <div className="mb-4 rounded-lg border border-amber-500/20 bg-amber-500/5 p-2 text-[10px] text-amber-300">
                      Review nodig voordat acties of connectors worden uitgebreid.
                    </div>
                  )}

                  <div className="flex gap-2">
                    {renderRestartButton(app, "h-8 flex-1")}
                    <Link to={`/apps/${app.id}`} className="flex-1">
                      <Button variant="outline" size="sm" className="w-full h-8 text-[10px] bg-slate-950 border-slate-800">Details</Button>
                    </Link>
                  </div>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      ) : (
        <div className="overflow-x-auto rounded-md border border-slate-800 bg-slate-900/50">
          <table className="w-full min-w-[760px] border-collapse text-left">
            <thead>
              <tr className="bg-slate-950 border-b border-slate-800">
                <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">App</th>
                <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">Status</th>
                <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">Risk</th>
                <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">Connector</th>
                <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500 text-right">Acties</th>
              </tr>
            </thead>
            <tbody>
              {visibleApps.map(app => (
                <tr key={app.id} className="[content-visibility:auto] [contain-intrinsic-size:72px] border-b border-slate-800 hover:bg-slate-900/50 transition-colors group">
                  <td className="px-6 py-4">
                    <Link to={`/apps/${app.id}`} className="flex items-center gap-3">
                      <Box className="w-4 h-4 text-blue-500" />
                      <div>
                        <p className="text-sm font-bold text-slate-200">{app.name}</p>
                        <p className="text-[10px] text-slate-500 uppercase">{app.category}</p>
                        {app.discoveryStatus && <p className="text-[10px] text-blue-400 uppercase">{app.source || 'discovered'} - {app.discoveryStatus}</p>}
                        {app.primary_container && <p className="text-[10px] text-slate-500">Container: {app.primary_container}</p>}
                      </div>
                    </Link>
                  </td>
                  <td className="px-6 py-4"><StatusChip status={app.status} /></td>
                  <td className="px-6 py-4"><RiskBadge level={app.criticality} /></td>
                  <td className="px-6 py-4">
                    <span className={cn(
                      "text-[10px] font-bold uppercase",
                      app.connectorStatus === 'connected' ? "text-emerald-500" : "text-amber-500"
                    )}>{(app.connector_type || app.connectorStatus).replace('_', ' ')}</span>
                  </td>
                  <td className="px-6 py-4 text-right">
                    <div className="flex justify-end gap-2">
                      {renderRestartButton(app, "h-7")}
                      <Link to={`/apps/${app.id}`}>
                        <Button variant="ghost" size="sm" className="text-blue-500 hover:text-blue-400 h-7 text-[10px]">Details</Button>
                      </Link>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {filteredApps.length > pageSize && (
        <nav aria-label="Paginering applicaties" className="flex flex-col gap-3 rounded-md border border-slate-800 bg-slate-900/50 p-3 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-xs text-slate-400">
            Apps {(visiblePage - 1) * pageSize + 1}–{Math.min(visiblePage * pageSize, filteredApps.length)} van {filteredApps.length}
          </p>
          <div className="flex items-center gap-2">
            <Button type="button" variant="outline" size="sm" disabled={visiblePage === 1} onClick={() => setPage(current => Math.max(1, current - 1))}>Vorige</Button>
            <span className="min-w-20 text-center text-xs text-slate-400">Pagina {visiblePage} van {pageCount}</span>
            <Button type="button" variant="outline" size="sm" disabled={visiblePage === pageCount} onClick={() => setPage(current => Math.min(pageCount, current + 1))}>Volgende</Button>
          </div>
        </nav>
      )}
    </div>
  );
};

export default Apps;
