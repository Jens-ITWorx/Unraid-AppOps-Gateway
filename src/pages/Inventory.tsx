import { useEffect, useMemo, useState } from "react";
import { Link, useLocation, useSearchParams } from "react-router-dom";
import { appopsClient } from "@/api/appopsClient";
import { ActionResult, App, AppContainerMapping, DiscoveredContainer, InventoryDiscoveryResult, InventoryDriftItem, InventoryRunSummary, SetupStatus } from "@/types/appops";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { StatusChip } from "@/components/StatusChip";
import { RiskBadge } from "@/components/RiskBadge";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { cn } from "@/lib/utils";
import { buildInventoryActionFollowUp, type InventoryActionFollowUp } from "@/lib/inventoryActionFollowup";
import { buildInventoryLedgerPosture, type InventoryLedgerTone } from "@/lib/inventoryLedgerView";
import { buildInventoryEmptyState, buildInventoryReviewQueue, setInventoryVisibleSelection, type InventoryReviewFilter } from "@/lib/inventoryReviewQueue";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { showError, showSuccess } from "@/utils/toast";
import { Boxes, CheckSquare, ChevronLeft, ChevronRight, GitCompare, Import, Info, Link2, Pencil, RefreshCw, Search, ShieldCheck, SplitSquareHorizontal, X } from "lucide-react";
import { formatOperatorError } from "@/lib/operatorError";
import { usePermission } from "@/hooks/useUserSession";

const statusClass = {
  discovered: "text-blue-400 border-blue-500/20 bg-blue-500/5",
  managed: "text-emerald-400 border-emerald-500/20 bg-emerald-500/5",
  ignored: "text-slate-400 border-slate-700 bg-slate-900",
  unmapped: "text-amber-400 border-amber-500/20 bg-amber-500/5",
  changed: "text-purple-300 border-purple-500/20 bg-purple-500/5",
  missing: "text-rose-400 border-rose-500/20 bg-rose-500/5",
};

const toPortText = (ports: unknown[]) => ports.length ? ports.map(String).join(", ") : "geen ports";
const reviewFilters: Array<{ id: InventoryReviewFilter; label: string }> = [
  { id: "all", label: "Alles" },
  { id: "actionable", label: "Te reviewen" },
  { id: "connector_ready", label: "Connector beschikbaar" },
  { id: "unknown", label: "Onbekend" },
  { id: "protected", label: "Protected" },
  { id: "changed", label: "Gewijzigd" },
  { id: "closed", label: "Afgehandeld" },
];

const actionCopy = {
  import_connector: "Import met connector-defaults",
  review_protected: "Operator review",
  review_generic: "Review generic profile",
  monitor_closed: "Geen actie",
};

const criticalityOptions = ["low", "medium", "high", "critical"] as const;
const REVIEW_PAGE_SIZE = 24;
const ledgerToneClass: Record<InventoryLedgerTone, string> = {
  success: "border-emerald-500/20 bg-emerald-500/5",
  warning: "border-amber-500/20 bg-amber-500/5",
  info: "border-blue-500/20 bg-blue-500/5",
};
const actionFollowUpToneClass: Record<InventoryActionFollowUp["tone"], string> = {
  success: "border-emerald-500/20 bg-emerald-500/5",
  warning: "border-amber-500/20 bg-amber-500/5",
  error: "border-rose-500/20 bg-rose-500/5",
};

const extractResultAppId = (result: ActionResult): string | undefined => {
  const app = (result as ActionResult & { app?: { id?: unknown } }).app;
  return typeof app?.id === "string" ? app.id : undefined;
};

const extractResultIncidentId = (result: ActionResult): string | undefined => {
  const incident = (result as ActionResult & { incident?: { id?: unknown } }).incident;
  const incidentId = (result as ActionResult & { incidentId?: unknown }).incidentId;
  if (typeof incident?.id === "string") return incident.id;
  return typeof incidentId === "string" ? incidentId : undefined;
};

const Inventory = () => {
  const operatorUnlocked = usePermission("inventory.manage");
  const location = useLocation();
  const [searchParams, setSearchParams] = useSearchParams();
  const defaultTab = location.pathname.includes("mapping") ? "mapping" : location.pathname.includes("drift") ? "drift" : "discovery";
  const [activeTab, setActiveTab] = useState(defaultTab);
  const [runs, setRuns] = useState<InventoryRunSummary[]>([]);
  const [containers, setContainers] = useState<DiscoveredContainer[]>([]);
  const [reviewRecordsLoaded, setReviewRecordsLoaded] = useState(false);
  const [apps, setApps] = useState<App[]>([]);
  const [mappings, setMappings] = useState<AppContainerMapping[]>([]);
  const [drift, setDrift] = useState<InventoryDriftItem[]>([]);
  const [lastResult, setLastResult] = useState<InventoryDiscoveryResult | null>(null);
  const [setupStatus, setSetupStatus] = useState<SetupStatus | null>(null);
  const [liveContainerCount, setLiveContainerCount] = useState<number | null>(null);
  const [liveContainerCountError, setLiveContainerCountError] = useState<string | null>(null);
  const [initialLoading, setInitialLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [partialLoadWarning, setPartialLoadWarning] = useState<string | null>(null);
  const [reviewFilter, setReviewFilter] = useState<InventoryReviewFilter>("actionable");
  const [reviewQuery, setReviewQuery] = useState((searchParams.get("query") || "").trim());
  const [reviewPage, setReviewPage] = useState(1);
  const [selectedContainers, setSelectedContainers] = useState<Record<string, boolean>>({});
  const [actionFollowUp, setActionFollowUp] = useState<InventoryActionFollowUp | null>(null);
  const [editingContainer, setEditingContainer] = useState<DiscoveredContainer | null>(null);
  const [mappingContainer, setMappingContainer] = useState<DiscoveredContainer | null>(null);
  const [reviewForm, setReviewForm] = useState({ displayName: "", category: "", criticality: "low", connectorType: "none", policyProfile: "default" });
  const [mappingAppId, setMappingAppId] = useState("");
  const [busy, setBusy] = useState(false);

  const refresh = async () => {
    setLoadError(null);
    setPartialLoadWarning(null);
    try {
      const [runResult, containerResult, appResult, mappingResult, driftResult, setupResult, liveContainersResult] = await Promise.allSettled([
        appopsClient.getInventoryRuns(),
        appopsClient.getDiscoveredContainers(),
        appopsClient.getApps(false),
        appopsClient.getInventoryMappings(),
        appopsClient.getInventoryDrift(),
        appopsClient.getSetupStatus(),
        appopsClient.getContainers(false),
      ]);

      const failedSources: string[] = [];
      if (runResult.status === "fulfilled") setRuns(runResult.value);
      else failedSources.push("discoveryruns");
      if (containerResult.status === "fulfilled") {
        setContainers(containerResult.value);
        setReviewRecordsLoaded(true);
      } else {
        failedSources.push("reviewrecords");
      }
      if (appResult.status === "fulfilled") setApps(appResult.value);
      else failedSources.push("apps");
      if (mappingResult.status === "fulfilled") setMappings(mappingResult.value);
      else failedSources.push("mappings");
      if (driftResult.status === "fulfilled") setDrift(driftResult.value);
      else failedSources.push("drift");

      if (failedSources.length === 5) {
        setLoadError("Geen van de primaire inventorybronnen kon worden geladen. Probeer opnieuw.");
      } else if (failedSources.length > 0) {
        setPartialLoadWarning(`Inventory is deels geladen. Tijdelijk niet beschikbaar: ${failedSources.join(", ")}.`);
      }

      if (setupResult.status === "fulfilled") setSetupStatus(setupResult.value);
      if (liveContainersResult.status === "fulfilled") {
        setLiveContainerCount(liveContainersResult.value.length);
        setLiveContainerCountError(null);
      } else {
        setLiveContainerCount(null);
        setLiveContainerCountError("Live Containers kon tijdelijk niet worden vergeleken.");
      }
    } catch (error) {
      setLoadError(formatOperatorError(error, "Inventory laden mislukt."));
    } finally {
      setInitialLoading(false);
    }
  };

  useEffect(() => {
    refresh();
  }, []);

  useEffect(() => {
    setReviewQuery((searchParams.get("query") || "").trim());
  }, [searchParams]);

  const summary = useMemo(() => {
    const latest = runs[0];
    return {
      containersFound: lastResult?.containersFound ?? latest?.containersFound ?? containers.length,
      newItems: lastResult?.newItems ?? latest?.newItems ?? containers.filter(item => item.importStatus === "discovered").length,
      changedItems: lastResult?.changedItems ?? latest?.changedItems ?? containers.filter(item => item.importStatus === "changed").length,
      unmanaged: containers.filter(item => !["managed", "ignored", "missing"].includes(item.importStatus)).length,
      ignored: containers.filter(item => item.importStatus === "ignored").length,
      missingConfig: lastResult?.status === "missing_config",
    };
  }, [containers, lastResult, runs]);
  const reviewQueue = useMemo(() => buildInventoryReviewQueue(containers, {
    filter: reviewFilter,
    query: reviewQuery,
  }, selectedContainers), [containers, reviewFilter, reviewQuery, selectedContainers]);
  const reviewPageCount = Math.max(1, Math.ceil(reviewQueue.items.length / REVIEW_PAGE_SIZE));
  const activeReviewPage = Math.min(reviewPage, reviewPageCount);
  const pagedReviewItems = useMemo(() => {
    const offset = (activeReviewPage - 1) * REVIEW_PAGE_SIZE;
    return reviewQueue.items.slice(offset, offset + REVIEW_PAGE_SIZE);
  }, [activeReviewPage, reviewQueue.items]);
  const pageActionableIds = pagedReviewItems.filter(item => item.actionable).map(item => item.id);
  const selectedPageActionable = pageActionableIds.filter(id => selectedContainers[id]).length;
  const allPageActionableSelected = pageActionableIds.length > 0 && selectedPageActionable === pageActionableIds.length;
  const reviewPageStart = reviewQueue.items.length === 0 ? 0 : ((activeReviewPage - 1) * REVIEW_PAGE_SIZE) + 1;
  const reviewPageEnd = Math.min(activeReviewPage * REVIEW_PAGE_SIZE, reviewQueue.items.length);
  const inventoryEmptyState = reviewQueue.items.length === 0
    ? buildInventoryEmptyState({
        totalContainers: containers.length,
        visibleContainers: reviewQueue.items.length,
        query: reviewQuery,
        filter: reviewFilter,
      })
    : null;
  const managedApps = useMemo(() => apps.filter(app => !app.id.startsWith("discovered-")), [apps]);
  const inventoryLedgerPosture = useMemo(() => buildInventoryLedgerPosture({
    liveContainerCount,
    reviewRecordCount: containers.length,
    latestRunContainersFound: runs[0]?.containersFound ?? null,
    liveError: liveContainerCountError,
  }), [containers.length, liveContainerCount, liveContainerCountError, runs]);

  useEffect(() => {
    if (reviewPage > reviewPageCount) setReviewPage(reviewPageCount);
  }, [reviewPage, reviewPageCount]);

  const runDiscovery = async () => {
    setBusy(true);
    const result = await appopsClient.runInventoryDiscovery();
    setLastResult(result);
    setBusy(false);
    await refresh();
    setActionFollowUp(buildInventoryActionFollowUp({
      kind: "discovery_run",
      success: result.success,
      count: result.containersFound,
      message: result.status === "missing_config" ? "Portainer configuratie ontbreekt voor read-only discovery." : undefined,
    }));
    if (result.success) {
      showSuccess(`Discovery afgerond: ${result.containersFound} containers gevonden.`);
    } else {
      showError(result.status === "missing_config" ? "Portainer configuratie ontbreekt." : "Discovery mislukt.");
    }
  };

  const importContainer = async (id: string) => {
    const result = await appopsClient.importDiscoveredContainer(id);
    const container = containers.find(item => item.id === id);
    setActionFollowUp(buildInventoryActionFollowUp({
      kind: "single_import",
      success: result.success,
      appId: extractResultAppId(result),
      containerName: container?.name,
      message: result.message,
    }));
    if (result.success) showSuccess(result.message);
    else showError(result.message);
    await refresh();
  };

  const ignoreContainer = async (id: string) => {
    const result = await appopsClient.ignoreDiscoveredContainer(id);
    const container = containers.find(item => item.id === id);
    setActionFollowUp(buildInventoryActionFollowUp({
      kind: "single_ignore",
      success: result.success,
      containerName: container?.name,
      message: result.message,
    }));
    if (result.success) showSuccess(result.message);
    else showError(result.message);
    await refresh();
  };

  const openEditDialog = (container: DiscoveredContainer) => {
    setEditingContainer(container);
    setReviewForm({
      displayName: container.displayName || container.name,
      category: container.suggestedCategory || "unknown",
      criticality: container.suggestedCriticality || "low",
      connectorType: container.suggestedConnector || container.connectorType || "none",
      policyProfile: container.suggestedPolicyProfile || container.policyProfile || "default",
    });
  };

  const saveReviewMetadata = async () => {
    if (!editingContainer) return;
    setBusy(true);
    const result = await appopsClient.updateDiscoveredReview({
      discoveredContainerId: editingContainer.id,
      displayName: reviewForm.displayName,
      category: reviewForm.category,
      criticality: reviewForm.criticality as typeof criticalityOptions[number],
      connectorType: reviewForm.connectorType,
      policyProfile: reviewForm.policyProfile,
    });
    setBusy(false);
    if (result.success) {
      showSuccess(result.message || "Review metadata opgeslagen.");
      setActionFollowUp(buildInventoryActionFollowUp({
        kind: "review_metadata",
        success: true,
        containerName: editingContainer.name,
      }));
      setEditingContainer(null);
      await refresh();
    } else {
      setActionFollowUp(buildInventoryActionFollowUp({
        kind: "review_metadata",
        success: false,
        containerName: editingContainer.name,
        message: result.message || "Review metadata kon niet worden opgeslagen.",
      }));
      showError(result.message || "Review metadata kon niet worden opgeslagen.");
    }
  };

  const openMapDialog = (container: DiscoveredContainer) => {
    setMappingContainer(container);
    setMappingAppId(container.matchedAppId || container.suggestedAppId || managedApps[0]?.id || "");
  };

  const saveExistingMapping = async () => {
    if (!mappingContainer || !mappingAppId) return;
    setBusy(true);
    const result = await appopsClient.mapDiscoveredToExisting({ discoveredContainerId: mappingContainer.id, appId: mappingAppId });
    setBusy(false);
    if (result.success) {
      showSuccess(result.message || "Container gekoppeld aan bestaande app.");
      setActionFollowUp(buildInventoryActionFollowUp({
        kind: "mapping_saved",
        success: true,
        appId: mappingAppId,
        containerName: mappingContainer.name,
      }));
      setMappingContainer(null);
      setMappingAppId("");
      await refresh();
    } else {
      setActionFollowUp(buildInventoryActionFollowUp({
        kind: "mapping_saved",
        success: false,
        appId: mappingAppId,
        containerName: mappingContainer.name,
        message: result.message || "Mapping kon niet worden opgeslagen.",
      }));
      showError(result.message || "Mapping kon niet worden opgeslagen.");
    }
  };

  const setVisibleSelection = (checked: boolean) => {
    setSelectedContainers(previous => setInventoryVisibleSelection(pagedReviewItems, previous, checked));
  };

  const resetReviewFilters = () => {
    setReviewFilter("all");
    setReviewQuery("");
    setReviewPage(1);
    setSearchParams({});
  };

  const toggleContainer = (id: string) => {
    setSelectedContainers(previous => {
      const next = { ...previous };
      if (next[id]) delete next[id];
      else next[id] = true;
      return next;
    });
  };

  const selectedActionableItems = () => reviewQueue.items.filter(item => selectedContainers[item.id] && item.actionable);

  const importSelected = async () => {
    const selected = selectedActionableItems();
    if (selected.length === 0) return;
    setBusy(true);
    const results: ActionResult[] = [];
    for (const item of selected) {
      results.push(await appopsClient.importDiscoveredContainer(item.id));
    }
    setBusy(false);
    setSelectedContainers({});
    await refresh();
    const successCount = results.filter(result => result.success).length;
    const failedCount = selected.length - successCount;
    setActionFollowUp(buildInventoryActionFollowUp({
      kind: "bulk_import",
      success: failedCount === 0,
      count: successCount,
      message: failedCount > 0 ? `${successCount} item(s) geimporteerd, ${failedCount} item(s) mislukt.` : undefined,
    }));
    if (failedCount > 0) showError(`${successCount} item(s) geimporteerd, ${failedCount} item(s) mislukt.`);
    else showSuccess(`${selected.length} item(s) geimporteerd met safe defaults.`);
  };

  const ignoreSelected = async () => {
    const selected = selectedActionableItems();
    if (selected.length === 0) return;
    setBusy(true);
    const results: ActionResult[] = [];
    for (const item of selected) {
      results.push(await appopsClient.ignoreDiscoveredContainer(item.id));
    }
    setBusy(false);
    setSelectedContainers({});
    await refresh();
    const successCount = results.filter(result => result.success).length;
    const failedCount = selected.length - successCount;
    setActionFollowUp(buildInventoryActionFollowUp({
      kind: "bulk_ignore",
      success: failedCount === 0,
      count: successCount,
      message: failedCount > 0 ? `${successCount} item(s) genegeerd, ${failedCount} item(s) mislukt.` : undefined,
    }));
    if (failedCount > 0) showError(`${successCount} item(s) genegeerd, ${failedCount} item(s) mislukt.`);
    else showSuccess(`${selected.length} item(s) genegeerd.`);
  };

  const updateBaseline = async () => {
    setBusy(true);
    try {
      const result = await appopsClient.updateInventoryBaseline();
      setActionFollowUp(buildInventoryActionFollowUp({
        kind: "baseline_update",
        success: result.success,
        message: result.message,
      }));
      if (result.success) {
        showSuccess(result.message);
        await refresh();
      } else {
        showError(result.message);
      }
    } finally {
      setBusy(false);
    }
  };

  const acknowledgeDrift = async (id: string) => {
    setBusy(true);
    const result = await appopsClient.acknowledgeInventoryDrift(id);
    setBusy(false);
    if (result.success) {
      showSuccess(result.message || "Drift acknowledged.");
      setActionFollowUp(buildInventoryActionFollowUp({
        kind: "drift_acknowledged",
        success: true,
        driftId: id,
      }));
      await refresh();
    } else {
      setActionFollowUp(buildInventoryActionFollowUp({
        kind: "drift_acknowledged",
        success: false,
        driftId: id,
        message: result.message || "Drift acknowledge mislukt.",
      }));
      showError(result.message || "Drift acknowledge mislukt.");
    }
  };

  const createDriftIncident = async (id: string) => {
    setBusy(true);
    const result = await appopsClient.createInventoryDriftIncident(id);
    setBusy(false);
    if (result.success) {
      showSuccess(result.message || "Incident aangemaakt.");
      setActionFollowUp(buildInventoryActionFollowUp({
        kind: "drift_incident",
        success: true,
        driftId: id,
        incidentId: extractResultIncidentId(result),
      }));
    } else {
      setActionFollowUp(buildInventoryActionFollowUp({
        kind: "drift_incident",
        success: false,
        driftId: id,
        message: result.message || "Incident aanmaken mislukt.",
      }));
      showError(result.message || "Incident aanmaken mislukt.");
    }
  };

  const pageHeader = (
    <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
      <div>
        <h2 className="text-3xl font-bold tracking-tight text-white">Inventory Review</h2>
        <p className="text-slate-400 mt-1">Reviewledger voor discovery, importbeslissingen en drift. Gebruik Containers voor actuele runtime-state.</p>
      </div>
      <Button onClick={runDiscovery} disabled={!operatorUnlocked || busy || initialLoading} title={operatorUnlocked ? undefined : "Je account mag geen discovery starten."} className="bg-blue-600 hover:bg-blue-500">
        <RefreshCw className={cn("w-4 h-4 mr-2", (busy || initialLoading) && "animate-spin")} />
        Run Discovery
      </Button>
    </div>
  );

  if (initialLoading) {
    return (
      <div className="space-y-8">
        {pageHeader}
        <RouteLoadingCard state={buildRouteLoadingState("inventory")} />
      </div>
    );
  }

  return (
    <div className="space-y-8">
      {pageHeader}

      {loadError && (
        <Card className="bg-rose-500/5 border-rose-500/20">
          <CardContent className="p-4 text-sm text-rose-100">
            Inventory laden mislukt: {loadError}
            <Button size="sm" onClick={refresh} variant="outline" className="ml-3 border-rose-500/20 bg-slate-950 text-rose-100">
              Opnieuw laden
            </Button>
          </CardContent>
        </Card>
      )}

      {partialLoadWarning && (
        <Card className="border-amber-500/20 bg-amber-500/5">
          <CardContent className="flex flex-col gap-3 p-4 text-sm text-amber-100 sm:flex-row sm:items-center sm:justify-between">
            <span>{partialLoadWarning} Beschikbare ledgerdata blijft zichtbaar.</span>
            <Button size="sm" onClick={refresh} variant="outline" className="shrink-0 border-amber-500/20 bg-slate-950 text-amber-100">
              Opnieuw laden
            </Button>
          </CardContent>
        </Card>
      )}

      {summary.missingConfig && (
        <Card className="bg-amber-500/5 border-amber-500/20">
          <CardContent className="p-4 text-sm text-amber-300">
            Portainer discovery heeft `PORTAINER_URL`, `PORTAINER_API_KEY` en `PORTAINER_ENDPOINT_ID` nodig. Er is niets uitgevoerd of gemuteerd.
            <Link to="/setup" className="ml-2 font-bold text-amber-100 underline">Open Setup Portainer</Link>
          </CardContent>
        </Card>
      )}

      {!loadError && reviewRecordsLoaded && !summary.missingConfig && containers.length === 0 && (
        <Card className="bg-blue-500/5 border-blue-500/20">
          <CardContent className="p-4 text-sm text-blue-200">
            Nog geen discovery run gevonden. Start via setup of draai discovery vanuit deze pagina.
            <Link to="/setup" className="ml-2 font-bold text-blue-100 underline">Open First Run Setup</Link>
            {setupStatus && !setupStatus.liveReady && <span className="ml-2 text-blue-300">Setup status: required blockers open.</span>}
          </CardContent>
        </Card>
      )}

      {actionFollowUp && (
        <Card className={cn("border", actionFollowUpToneClass[actionFollowUp.tone])}>
          <CardContent className="p-4">
            <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
              <div className="flex min-w-0 items-start gap-3">
                <div className="rounded-lg border border-slate-700 bg-slate-950 p-2 text-slate-200">
                  <Info className="h-4 w-4" />
                </div>
                <div className="min-w-0">
                  <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Actie follow-up</p>
                  <h3 className="mt-1 text-sm font-bold text-slate-100">{actionFollowUp.title}</h3>
                  <p className="mt-1 max-w-4xl text-xs leading-5 text-slate-300">{actionFollowUp.message}</p>
                  {actionFollowUp.details.length > 0 && (
                    <div className="mt-2 space-y-1">
                      {actionFollowUp.details.map(detail => (
                        <p key={detail} className="text-[10px] leading-4 text-slate-500">{detail}</p>
                      ))}
                    </div>
                  )}
                </div>
              </div>
              <Button size="sm" variant="ghost" onClick={() => setActionFollowUp(null)} className="self-start text-slate-400 hover:bg-slate-900 hover:text-slate-100">
                <X className="h-4 w-4" />
              </Button>
            </div>
            <div className="mt-4 flex flex-wrap gap-2">
              {actionFollowUp.actions.map(action => (
                <Button key={`${action.label}-${action.href}`} size="sm" asChild variant="outline" className="border-slate-800 bg-slate-950 text-slate-200">
                  <Link to={action.href}>{action.label}</Link>
                </Button>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      <Card className={cn("border", ledgerToneClass[inventoryLedgerPosture.tone])}>
        <CardContent className="p-4">
          <div className="flex flex-col gap-4 xl:flex-row xl:items-center xl:justify-between">
            <div className="flex min-w-0 items-start gap-3">
              <div className="rounded-lg border border-slate-700 bg-slate-950 p-2 text-slate-200">
                <Info className="h-4 w-4" />
              </div>
              <div className="min-w-0">
                <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Broncontext</p>
                <h3 className="mt-1 text-sm font-bold text-slate-100">{inventoryLedgerPosture.title}</h3>
                <p className="mt-1 max-w-4xl text-xs leading-5 text-slate-400">{inventoryLedgerPosture.message}</p>
              </div>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3 xl:min-w-[460px]">
              {[
                ["Runtime", inventoryLedgerPosture.liveContainerCountLabel],
                ["Review", inventoryLedgerPosture.reviewRecordCountLabel],
                ["Discovery", inventoryLedgerPosture.latestRunCountLabel],
              ].map(([label, value]) => (
                <div key={label} className="rounded border border-slate-800 bg-slate-950 px-3 py-2">
                  <p className="text-[10px] font-bold uppercase text-slate-500">{label}</p>
                  <p className="mt-1 text-sm font-bold text-slate-100">{value}</p>
                </div>
              ))}
            </div>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" onClick={runDiscovery} disabled={!operatorUnlocked || busy} className="bg-blue-600 hover:bg-blue-500">
                <RefreshCw className={cn("mr-2 h-4 w-4", busy && "animate-spin")} />
                Run Discovery
              </Button>
              <Button size="sm" asChild variant="outline" className="border-slate-800 bg-slate-950">
                <Link to="/containers">Open Containers</Link>
              </Button>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        {[
          ["Containers", summary.containersFound],
          ["Nieuw", summary.newItems],
          ["Gewijzigd", summary.changedItems],
          ["Unmanaged", summary.unmanaged],
          ["Ignored", summary.ignored],
        ].map(([label, value]) => (
          <Card key={label} className="bg-slate-900/50 border-slate-800">
            <CardContent className="p-4">
              <p className="text-[10px] uppercase text-slate-500 font-bold mb-1">{label}</p>
              <p className="text-2xl font-bold text-white">{value}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      <Card className="border-slate-800 bg-slate-900/50">
        <CardHeader className="pb-3">
          <div className="flex flex-col gap-3 lg:flex-row lg:items-end lg:justify-between">
            <div>
              <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Review cockpit</CardTitle>
              <p className="mt-1 text-xs text-slate-500">Prioriteer discovery-items, selecteer zichtbare acties en rond bulkwerk af zonder setup heen-en-weer.</p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" onClick={() => setVisibleSelection(true)} disabled={pageActionableIds.length === 0 || allPageActionableSelected} variant="outline" className="border-slate-800 bg-slate-950">
                <CheckSquare className="mr-2 h-4 w-4" /> Selecteer zichtbaar
              </Button>
              <Button size="sm" onClick={() => setVisibleSelection(false)} disabled={selectedPageActionable === 0} variant="outline" className="border-slate-800 bg-slate-950">
                Zichtbare selectie wissen
              </Button>
              <Button size="sm" onClick={importSelected} disabled={!operatorUnlocked || busy || reviewQueue.selectedVisibleActionable === 0} className="bg-emerald-600 hover:bg-emerald-500">
                <Import className="mr-2 h-4 w-4" /> Selectie importeren
              </Button>
              <Button size="sm" onClick={ignoreSelected} disabled={!operatorUnlocked || busy || reviewQueue.selectedVisibleActionable === 0} variant="outline" className="border-slate-800 bg-slate-950">
                Selectie negeren
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
            {reviewQueue.lanes.map(lane => (
              <button
                key={lane.id}
                type="button"
                onClick={() => { setReviewFilter(lane.filter); setReviewPage(1); }}
                className={cn(
                  "rounded border p-3 text-left transition-colors",
                  reviewFilter === lane.filter ? "border-blue-500/40 bg-blue-500/10" : "border-slate-800 bg-slate-950 hover:border-slate-700"
                )}
              >
                <div className="flex items-center justify-between gap-3">
                  <p className="text-xs font-bold text-slate-100">{lane.label}</p>
                  <span className="text-lg font-bold text-white">{lane.count}</span>
                </div>
                <p className="mt-1 text-[10px] leading-4 text-slate-500">{lane.description}</p>
              </button>
            ))}
          </div>
          <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
            <div className="relative min-w-0 flex-1">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
              <Input
                value={reviewQuery}
                onChange={event => {
                  const value = event.target.value;
                  setReviewQuery(value);
                  setReviewPage(1);
                  setSearchParams(value.trim() ? { query: value.trim() } : {});
                }}
                className="border-slate-800 bg-slate-950 pl-9"
                placeholder="Zoek naam, image, category, connector of policy"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              {reviewFilters.map(filter => (
                <Button key={filter.id} size="sm" type="button" variant="outline" onClick={() => { setReviewFilter(filter.id); setReviewPage(1); }} className={cn("border-slate-800 bg-slate-950 text-slate-300", reviewFilter === filter.id && "border-blue-500/50 bg-blue-500/10 text-blue-100")}>
                  {filter.label}
                </Button>
              ))}
            </div>
          </div>
          <p className="text-xs text-slate-500">
            <span className="font-bold text-slate-200">{selectedPageActionable}</span> van <span className="font-bold text-slate-200">{pageActionableIds.length}</span> actionable items op deze pagina geselecteerd.
            {reviewQueue.selectedTotal > selectedPageActionable && <span className="ml-1">({reviewQueue.selectedTotal - selectedPageActionable} buiten deze pagina blijft geselecteerd)</span>}
          </p>
        </CardContent>
      </Card>

      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
        <TabsList className="bg-slate-900 border-slate-800">
          <TabsTrigger value="discovery"><Boxes className="w-4 h-4 mr-2" /> Discovery</TabsTrigger>
          <TabsTrigger value="mapping"><SplitSquareHorizontal className="w-4 h-4 mr-2" /> Mapping</TabsTrigger>
          <TabsTrigger value="drift"><GitCompare className="w-4 h-4 mr-2" /> Drift</TabsTrigger>
        </TabsList>

        <TabsContent value="discovery">
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2 2xl:grid-cols-3">
            {pagedReviewItems.map(container => (
              <Card key={container.id} className="bg-slate-900/50 border-slate-800">
                <CardHeader className="pb-3">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex min-w-0 items-start gap-3">
                      <Checkbox checked={Boolean(selectedContainers[container.id])} disabled={!container.actionable} onCheckedChange={() => toggleContainer(container.id)} className="mt-1" />
                      <div className="min-w-0">
                      <CardTitle className="text-sm text-white">{container.name}</CardTitle>
                      <p className="text-[10px] text-slate-500 mt-1 font-mono">{container.image}</p>
                      </div>
                    </div>
                    <span className={cn("px-2 py-1 rounded border text-[10px] uppercase font-bold", statusClass[container.importStatus])}>
                      {container.importStatus}
                    </span>
                  </div>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                    <div><p className="text-[10px] text-slate-500 uppercase font-bold">State</p><StatusChip status={container.state === "running" ? "running" : "warning"} /></div>
                    <div><p className="text-[10px] text-slate-500 uppercase font-bold">Category</p><p className="text-xs text-slate-200">{container.suggestedCategory}</p></div>
                    <div><p className="text-[10px] text-slate-500 uppercase font-bold">Risk</p><RiskBadge level={container.suggestedCriticality} /></div>
                    <div><p className="text-[10px] text-slate-500 uppercase font-bold">Confidence</p><p className="text-xs text-slate-200">{Math.round(container.confidence * 100)}%</p></div>
                  </div>
                  <div className="text-[10px] text-slate-500 space-y-1">
                    <p>Ports: {toPortText(container.ports)}</p>
                    <p>Connector: {container.suggestedConnector}</p>
                    <p>Advies: {actionCopy[container.recommendedAction]}</p>
                    {container.protected && <p className="text-amber-400 flex items-center gap-1"><ShieldCheck className="w-3 h-3" /> Beschermd profiel geadviseerd</p>}
                    {container.reasons.map(reason => <p key={reason}>Reden: {reason}</p>)}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <Button size="sm" onClick={() => importContainer(container.id)} disabled={!operatorUnlocked || !container.actionable} className="bg-emerald-600 hover:bg-emerald-500">
                      <Import className="w-4 h-4 mr-2" /> Import
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => ignoreContainer(container.id)} disabled={!operatorUnlocked || !container.actionable} className="bg-slate-950 border-slate-800">Ignore</Button>
                    <Button size="sm" variant="outline" onClick={() => openEditDialog(container)} disabled={!container.actionable} className="bg-slate-950 border-slate-800">
                      <Pencil className="mr-2 h-4 w-4" /> Edit before import
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => openMapDialog(container)} disabled={!container.actionable || managedApps.length === 0} className="bg-slate-950 border-slate-800">
                      <Link2 className="mr-2 h-4 w-4" /> Map to existing app
                    </Button>
                  </div>
                </CardContent>
              </Card>
            ))}
            {reviewQueue.items.length === 0 && (
              <Card className="border-slate-800 bg-slate-900/50 xl:col-span-2 2xl:col-span-3">
                <CardContent className="space-y-4 p-6">
                  <div>
                    <h3 className="text-sm font-bold text-slate-100">{inventoryEmptyState?.title || "Geen inventory-items"}</h3>
                    <p className="mt-2 text-sm leading-6 text-slate-500">{inventoryEmptyState?.message || "Geen inventory-items voor deze filter of zoekopdracht."}</p>
                  </div>
                  <div className="flex flex-wrap gap-3">
                    {inventoryEmptyState?.actions.map(action => {
                      const isReset = action.href === "/inventory";
                      const isRunDiscovery = action.label === "Run Discovery";
                      return (
                        <Button
                          key={`${action.label}-${action.href}`}
                          asChild={!isReset && !isRunDiscovery}
                          variant={isReset || isRunDiscovery ? "default" : "outline"}
                          className={isReset || isRunDiscovery ? "" : "border-slate-800 bg-slate-950 text-slate-300"}
                          disabled={isRunDiscovery && busy}
                          onClick={isRunDiscovery ? runDiscovery : isReset ? resetReviewFilters : undefined}
                        >
                          {isReset || isRunDiscovery ? <span>{action.label}</span> : <Link to={action.href}>{action.label}</Link>}
                        </Button>
                      );
                    })}
                  </div>
                </CardContent>
              </Card>
            )}
          </div>
          {reviewQueue.items.length > REVIEW_PAGE_SIZE && (
            <div className="mt-4 flex flex-col gap-3 border-t border-slate-800 pt-4 sm:flex-row sm:items-center sm:justify-between">
              <p className="text-xs text-slate-500">Resultaten {reviewPageStart}-{reviewPageEnd} van {reviewQueue.items.length}</p>
              <div className="flex items-center gap-2">
                <Button type="button" size="icon" variant="outline" title="Vorige pagina" aria-label="Vorige pagina" disabled={activeReviewPage === 1} onClick={() => setReviewPage(page => Math.max(1, page - 1))} className="border-slate-800 bg-slate-950">
                  <ChevronLeft className="h-4 w-4" />
                </Button>
                <span className="min-w-20 text-center text-xs text-slate-400">{activeReviewPage} / {reviewPageCount}</span>
                <Button type="button" size="icon" variant="outline" title="Volgende pagina" aria-label="Volgende pagina" disabled={activeReviewPage === reviewPageCount} onClick={() => setReviewPage(page => Math.min(reviewPageCount, page + 1))} className="border-slate-800 bg-slate-950">
                  <ChevronRight className="h-4 w-4" />
                </Button>
              </div>
            </div>
          )}
        </TabsContent>

        <TabsContent value="mapping">
          <Card className="bg-slate-900/50 border-slate-800">
            <CardContent className="p-0 overflow-x-auto">
              <table className="w-full text-left min-w-[720px]">
                <thead className="bg-slate-950 border-b border-slate-800">
                  <tr>
                    <th className="px-4 py-3 text-[10px] uppercase text-slate-500">AppOps app</th>
                    <th className="px-4 py-3 text-[10px] uppercase text-slate-500">Container</th>
                    <th className="px-4 py-3 text-[10px] uppercase text-slate-500">Role</th>
                    <th className="px-4 py-3 text-[10px] uppercase text-slate-500">Source</th>
                    <th className="px-4 py-3 text-[10px] uppercase text-slate-500">Primary</th>
                  </tr>
                </thead>
                <tbody>
                  {mappings.map(mapping => (
                    <tr key={mapping.id} className="border-b border-slate-800">
                      <td className="px-4 py-3 text-sm text-slate-200">{mapping.appId}</td>
                      <td className="px-4 py-3 text-xs text-slate-400">{mapping.containerName}<span className="block font-mono text-[10px]">{mapping.containerId}</span></td>
                      <td className="px-4 py-3 text-xs text-slate-400">{mapping.role}</td>
                      <td className="px-4 py-3 text-xs text-slate-400">{mapping.source}</td>
                      <td className="px-4 py-3 text-xs text-slate-400">{mapping.isPrimary ? "yes" : "no"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="drift">
          <div className="mb-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <p className="text-sm font-medium text-slate-200">Drift ten opzichte van de opgeslagen inventory-baseline</p>
              <p className="text-xs text-slate-500">Baseline wijzigen past alleen AppOps-metadata aan en voert geen containeractie uit.</p>
            </div>
            <Button variant="outline" disabled={!operatorUnlocked || busy} onClick={updateBaseline} className="bg-slate-900 border-slate-800">Update baseline</Button>
          </div>
          <div className="space-y-3">
            {drift.length === 0 && (
              <Card className="border-slate-800 bg-slate-900/50">
                <CardContent className="flex flex-col items-center px-4 py-10 text-center">
                  <GitCompare className="mb-3 h-8 w-8 text-emerald-400" />
                  <p className="text-sm font-semibold text-slate-100">Geen open inventory-drift</p>
                  <p className="mt-1 max-w-xl text-xs text-slate-500">De actuele discovery-state wijkt niet af van het actieve referentiepunt, of er is nog maar één discoverymoment beschikbaar.</p>
                </CardContent>
              </Card>
            )}
            {drift.map((item, index) => (
              <Card key={item.driftId || `${item.containerId}-${item.type}-${index}`} className="bg-slate-900/50 border-slate-800">
                <CardContent className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-3">
                      <RiskBadge level={item.severity} />
                      <p className="text-sm font-bold text-slate-100">{item.type.replace(/_/g, " ")}</p>
                    </div>
                    <p className="text-xs text-slate-500 mt-1">{item.containerName} · {item.containerId}</p>
                    <p className="text-[10px] text-slate-500 mt-2">Before: {JSON.stringify(item.before)} → After: {JSON.stringify(item.after)}</p>
                  </div>
                  <div className="flex gap-2">
                    <Button size="sm" variant="outline" disabled={!operatorUnlocked || busy || !item.driftId} onClick={() => acknowledgeDrift(item.driftId)} className="bg-slate-950 border-slate-800">Acknowledge</Button>
                    <Button size="sm" variant="outline" disabled={!operatorUnlocked || busy || !item.driftId} onClick={() => createDriftIncident(item.driftId)} className="bg-slate-950 border-slate-800">Create incident</Button>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </TabsContent>
      </Tabs>

      <Dialog open={Boolean(editingContainer)} onOpenChange={(open) => !open && setEditingContainer(null)}>
        <DialogContent className="border-slate-800 bg-slate-950 text-slate-100 sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>Review metadata aanpassen</DialogTitle>
          </DialogHeader>
          <div className="grid gap-4 md:grid-cols-2">
            <div className="space-y-2 md:col-span-2">
              <Label htmlFor="review-display-name">Naam</Label>
              <Input id="review-display-name" value={reviewForm.displayName} onChange={event => setReviewForm(previous => ({ ...previous, displayName: event.target.value }))} className="border-slate-800 bg-slate-900" />
            </div>
            <div className="space-y-2">
              <Label htmlFor="review-category">Categorie</Label>
              <Input id="review-category" value={reviewForm.category} onChange={event => setReviewForm(previous => ({ ...previous, category: event.target.value }))} className="border-slate-800 bg-slate-900" />
            </div>
            <div className="space-y-2">
              <Label>Criticality</Label>
              <Select value={reviewForm.criticality} onValueChange={value => setReviewForm(previous => ({ ...previous, criticality: value }))}>
                <SelectTrigger className="border-slate-800 bg-slate-900">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent className="border-slate-800 bg-slate-950 text-slate-100">
                  {criticalityOptions.map(level => <SelectItem key={level} value={level}>{level}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label htmlFor="review-connector">Connector</Label>
              <Input id="review-connector" value={reviewForm.connectorType} onChange={event => setReviewForm(previous => ({ ...previous, connectorType: event.target.value }))} className="border-slate-800 bg-slate-900" />
            </div>
            <div className="space-y-2">
              <Label htmlFor="review-policy">Policy profile</Label>
              <Input id="review-policy" value={reviewForm.policyProfile} onChange={event => setReviewForm(previous => ({ ...previous, policyProfile: event.target.value }))} className="border-slate-800 bg-slate-900" />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditingContainer(null)} className="border-slate-800 bg-slate-900">Cancel</Button>
            <Button onClick={saveReviewMetadata} disabled={!operatorUnlocked || busy || !reviewForm.displayName.trim()} className="bg-blue-600 hover:bg-blue-500">Save metadata</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={Boolean(mappingContainer)} onOpenChange={(open) => !open && setMappingContainer(null)}>
        <DialogContent className="border-slate-800 bg-slate-950 text-slate-100 sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>Map naar bestaande app</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="rounded border border-slate-800 bg-slate-900 p-3">
              <p className="text-sm font-bold text-white">{mappingContainer?.name}</p>
              <p className="mt-1 font-mono text-[10px] text-slate-500">{mappingContainer?.containerId}</p>
            </div>
            <div className="space-y-2">
              <Label>Bestaande AppOps app</Label>
              <Select value={mappingAppId} onValueChange={setMappingAppId}>
                <SelectTrigger className="border-slate-800 bg-slate-900">
                  <SelectValue placeholder="Kies app" />
                </SelectTrigger>
                <SelectContent className="border-slate-800 bg-slate-950 text-slate-100">
                  {managedApps.map(app => <SelectItem key={app.id} value={app.id}>{app.name} ({app.id})</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            <p className="text-xs text-slate-500">Deze actie maakt alleen een AppOps mapping en zet voice-write acties uit; de container zelf wordt niet aangepast.</p>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setMappingContainer(null)} className="border-slate-800 bg-slate-900">Cancel</Button>
            <Button onClick={saveExistingMapping} disabled={!operatorUnlocked || busy || !mappingAppId} className="bg-blue-600 hover:bg-blue-500">Save mapping</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
};

export default Inventory;
