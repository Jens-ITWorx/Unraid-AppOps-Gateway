import { useCallback, useEffect, useMemo, useState } from "react";
import { AlertCircle, ArrowRight, CheckCircle2, Copy, EyeOff, Import, Link2, Loader2, Play, RefreshCw, Search, ShieldCheck, Unlink2 } from "lucide-react";
import { Link, useSearchParams } from "react-router-dom";
import { appopsClient } from "@/api/appopsClient";
import { AppContainerMapping, Connector, ConnectorBinding, ConnectorCandidate, ConnectorSettings, DiscoveredContainer, EnrollmentCapabilities, InventoryDiscoveryResult, SetupConnectionTestResult, SetupStatus } from "@/types/appops";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { RiskBadge } from "@/components/RiskBadge";
import { StatusChip } from "@/components/StatusChip";
import { buildSetupNextActions, SetupNextActionView } from "@/lib/setupNextActions";
import { parseSetupDeepLink } from "@/lib/setupDeepLink";
import { shouldShowManualSetupComplete } from "@/lib/setupCompletionView";
import { loadSetupConnectorContext } from "@/lib/setupConnectorContext";
import { buildSetupContextAlert } from "@/lib/setupContextView";
import { buildConnectorSaveFeedback, buildConnectorTestFeedback, type SetupConnectorFeedback } from "@/lib/setupConnectorFeedback";
import { buildReviewSelection, buildReviewWorkload, setVisibleActionableSelection, type ReviewWorkloadFilter } from "@/lib/reviewWorkload";
import { buildOptionalConnectorEditForm, emptyOptionalConnectorForm, mergeSafeConfigIntoOptionalForm, type OptionalConnectorForm } from "@/lib/setupConnectorForms";
import { cn } from "@/lib/utils";
import { showError, showSuccess } from "@/utils/toast";
import { formatOperatorError } from "@/lib/operatorError";

type ConnectorForm = {
  url: string;
  endpointId: string;
  verifyTls: boolean;
  apiKey: string;
};

const emptyForm: ConnectorForm = { url: "", endpointId: "1", verifyTls: false, apiKey: "" };

const stepOrder = ["welcome", "portainer", "unraid", "discovery", "review", "connectors", "voice", "complete"];
const reviewFilters: Array<{ id: ReviewWorkloadFilter; label: string }> = [
  { id: "all", label: "Alles" },
  { id: "actionable", label: "Te reviewen" },
  { id: "protected", label: "Protected" },
  { id: "unknown", label: "Unknown" },
  { id: "high_risk", label: "High risk" },
];

const statusClass = {
  pending: "border-slate-800 bg-slate-900 text-slate-400",
  complete: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  warning: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  failed: "border-rose-500/30 bg-rose-500/10 text-rose-300",
};

const toForm = (settings?: ConnectorSettings): ConnectorForm => ({
  url: settings?.safeConfig.url || "",
  endpointId: settings?.safeConfig.endpointId || "1",
  verifyTls: Boolean(settings?.safeConfig.verifyTls),
  apiKey: "",
});

const mergeSafeConfigIntoForm = (current: ConnectorForm, settings?: ConnectorSettings): ConnectorForm => ({
  ...toForm(settings),
  apiKey: current.apiKey,
});

const cleanUrl = (value: string) => value.trim().replace(/\/+$/, "");
const cleanText = (value: string) => value.trim();

const connectorSecretLabel = (connectorId: string) => {
  if (connectorId === "nginx_proxy_manager") return "NPM secret / password";
  if (connectorId === "authentik") return "Authentik token";
  if (connectorId === "deluge") return "Deluge password";
  if (connectorId === "plex") return "Plex token";
  if (connectorId === "tautulli") return "Tautulli API key";
  return "API key / secret";
};

const connectorUrlLabel = (connectorId: string) => {
  if (connectorId === "nginx_proxy_manager") return "NPM URL";
  return `${connectorId.replace(/_/g, " ")} URL`;
};

const connectorSecretHelp = (connectorId: string) => {
  if (connectorId === "authentik") {
    return "Gebruik de waarde van een Authentik API Token. Niet de tokennaam, identifier of een App password; API tokens kunnen verlopen.";
  }
  return "Write-only opgeslagen; bestaande waarden worden niet teruggestuurd.";
};

const Setup = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const [activeStep, setActiveStep] = useState("welcome");
  const [highlightedConnectorId, setHighlightedConnectorId] = useState<string | null>(null);
  const [status, setStatus] = useState<SetupStatus | null>(null);
  const [settings, setSettings] = useState<ConnectorSettings[]>([]);
  const [connectors, setConnectors] = useState<Connector[]>([]);
  const [containers, setContainers] = useState<DiscoveredContainer[]>([]);
  const [mappings, setMappings] = useState<AppContainerMapping[]>([]);
  const [candidates, setCandidates] = useState<Record<string, ConnectorCandidate[]>>({});
  const [bindings, setBindings] = useState<Record<string, ConnectorBinding[]>>({});
  const [portainerForm, setPortainerForm] = useState<ConnectorForm>(emptyForm);
  const [unraidForm, setUnraidForm] = useState<ConnectorForm>(emptyForm);
  const [optionalConnectorForms, setOptionalConnectorForms] = useState<Record<string, OptionalConnectorForm>>({});
  const [editingOptionalConnectors, setEditingOptionalConnectors] = useState<Record<string, boolean>>({});
  const [selectedContainers, setSelectedContainers] = useState<Record<string, boolean>>({});
  const [reviewFilter, setReviewFilter] = useState<ReviewWorkloadFilter>("actionable");
  const [reviewQuery, setReviewQuery] = useState("");
  const [connectorContextLoaded, setConnectorContextLoaded] = useState(false);
  const [connectorContextLoading, setConnectorContextLoading] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, SetupConnectionTestResult>>({});
  const [saveFeedback, setSaveFeedback] = useState<Record<string, SetupConnectorFeedback>>({});
  const [lastDiscovery, setLastDiscovery] = useState<InventoryDiscoveryResult | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [enrollmentCapabilities, setEnrollmentCapabilities] = useState<EnrollmentCapabilities | null>(null);

  const connectorSettings = useMemo(() => Object.fromEntries(settings.map(item => [item.connectorId, item])), [settings]);
  const requiredWarnings = useMemo(() => (status?.steps || []).filter(step => step.required && step.status !== "complete"), [status]);
  const setupVisuallyComplete = Boolean(status?.liveReady || status?.setupComplete);
  const showManualCompleteFallback = shouldShowManualSetupComplete(status);
  const coveragePartial = Boolean(status?.liveReady && !status?.coverageComplete);
  const homeAssistantMissing = Boolean(status?.missingOptionalSources.includes("home_assistant"));
  const voiceWarningText = homeAssistantMissing
    ? "Home Assistant connector mist HOME_ASSISTANT_URL en HOME_ASSISTANT_TOKEN. Configureer die via Notifications of de connectorconfig."
    : "APP_OPS_VOICE_TOKEN ontbreekt of is nog niet bevestigd.";
  const nextActionViews = useMemo(() => buildSetupNextActions(status), [status]);
  const setupContextAlert = buildSetupContextAlert(loadError);
  const reviewWorkload = useMemo(() => buildReviewWorkload(containers, {
    filter: reviewFilter,
    query: reviewQuery,
  }), [containers, reviewFilter, reviewQuery]);
  const reviewSelection = useMemo(() => buildReviewSelection(reviewWorkload.items, selectedContainers), [reviewWorkload.items, selectedContainers]);

  const loadConnectorContext = useCallback(async (items: Connector[], force = false) => {
    if (connectorContextLoading || (!force && connectorContextLoaded) || items.length === 0) return;
    setConnectorContextLoading(true);
    try {
      const result = await loadSetupConnectorContext(items, {
        getCandidates: appopsClient.getConnectorCandidates,
        getBindings: appopsClient.getConnectorBindings,
      });
      setCandidates(result.candidates);
      setBindings(result.bindings);
      setConnectorContextLoaded(!result.partial);

      if (result.partial) {
        setLoadError("Connector-bind context deels niet geladen. Basisstatus blijft bruikbaar; probeer opnieuw als bind-candidates ontbreken.");
      } else {
        setLoadError(null);
      }
    } catch {
      setLoadError("Connector-bind context deels niet geladen. Basisstatus blijft bruikbaar; probeer opnieuw als bind-candidates ontbreken.");
    } finally {
      setConnectorContextLoading(false);
    }
  }, [connectorContextLoaded, connectorContextLoading]);

  const retryConnectorContext = useCallback(() => {
    setConnectorContextLoaded(false);
    setLoadError(null);
    void loadConnectorContext(connectors, true);
  }, [connectors, loadConnectorContext]);

  const load = useCallback(async () => {
    try {
      setLoadError(null);
      const setupStatus = await appopsClient.getSetupStatus();
      setStatus(setupStatus);
      const [connectorSettingsData, connectorData, containerData, mappingData] = await Promise.all([
        appopsClient.getConnectorSettings(),
        appopsClient.getConnectors(),
        appopsClient.getDiscoveredContainers(),
        appopsClient.getInventoryMappings(),
      ]);
      setStatus(setupStatus);
      setSettings(connectorSettingsData);
      setConnectors(connectorData);
      setContainers(containerData);
      setMappings(mappingData);
      setLoadError(null);
      setPortainerForm(current => mergeSafeConfigIntoForm(current, connectorSettingsData.find(item => item.connectorId === "portainer")));
      setUnraidForm(current => mergeSafeConfigIntoForm(current, connectorSettingsData.find(item => item.connectorId === "unraid")));
      setOptionalConnectorForms(current => Object.fromEntries(
        connectorSettingsData
          .filter(item => !["portainer", "unraid"].includes(item.connectorId))
          .map(item => [item.connectorId, mergeSafeConfigIntoOptionalForm(current[item.connectorId] || emptyOptionalConnectorForm, item)])
      ));
      try {
        setEnrollmentCapabilities(await appopsClient.getEnrollmentCapabilities());
      } catch {
        setEnrollmentCapabilities(null);
      }
    } catch (error) {
      const message = formatOperatorError(error, "Setup context laden mislukt.");
      setLoadError(message);
      showError(message);
    }
  }, []);

  const beginOptionalConnectorEdit = useCallback((connectorId: string) => {
    setOptionalConnectorForms(previous => ({
      ...previous,
      [connectorId]: buildOptionalConnectorEditForm(previous[connectorId], connectorSettings[connectorId]),
    }));
    setEditingOptionalConnectors(previous => ({ ...previous, [connectorId]: true }));
  }, [connectorSettings]);

  const scrollToConnector = useCallback((connectorId: string) => {
    window.setTimeout(() => {
      document.getElementById(`setup-connector-${connectorId}`)?.scrollIntoView({
        behavior: "smooth",
        block: "start",
      });
    }, 100);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    const target = parseSetupDeepLink(searchParams.toString());
    if (!target) return;

    setActiveStep(target.step);
    if (target.connectorId) {
      beginOptionalConnectorEdit(target.connectorId);
      setHighlightedConnectorId(target.connectorId);
      scrollToConnector(target.connectorId);
    }
  }, [beginOptionalConnectorEdit, scrollToConnector, searchParams]);

  useEffect(() => {
    if (activeStep === "connectors" && highlightedConnectorId) {
      void loadConnectorContext(connectors);
      scrollToConnector(highlightedConnectorId);
    }
  }, [activeStep, connectors, highlightedConnectorId, loadConnectorContext, scrollToConnector]);

  useEffect(() => {
    if (activeStep === "connectors") {
      void loadConnectorContext(connectors);
    }
  }, [activeStep, connectors, loadConnectorContext]);

  const discoverySummary = useMemo(() => {
    const unknown = containers.filter(item => item.suggestedAppType === "unknown").length;
    const protectedSuggestions = containers.filter(item => item.protected).length;
    const connectorCandidates = Object.values(candidates).reduce((sum, items) => sum + items.length, 0);
    return { unknown, protectedSuggestions, connectorCandidates };
  }, [candidates, containers]);

  const saveConnector = async (connectorId: "portainer" | "unraid") => {
    const form = connectorId === "portainer" ? portainerForm : unraidForm;
    const current = connectorSettings[connectorId];
    const apiKey = cleanText(form.apiKey);
    if (!cleanUrl(form.url)) {
      showError(`Vul de ${connectorId === "portainer" ? "Portainer" : "Unraid"} URL in.`);
      return;
    }
    if (!current?.hasSecret && !apiKey) {
      showError(`Vul de ${connectorId === "portainer" ? "Portainer" : "Unraid"} API key in voordat je opslaat.`);
      return;
    }
    setBusy(`save-${connectorId}`);
    try {
      const payload = await appopsClient.updateConnectorSettings(connectorId, {
        url: cleanUrl(form.url),
        endpointId: connectorId === "portainer" ? cleanText(form.endpointId) : undefined,
        verifyTls: form.verifyTls,
        apiKey,
      });
      setSaveFeedback(previous => ({
        ...previous,
        [connectorId]: buildConnectorSaveFeedback(connectorId, payload, Boolean(apiKey)),
      }));
      setTestResults(previous => {
        const next = { ...previous };
        delete next[connectorId];
        return next;
      });
      setSettings(previous => [...previous.filter(item => item.connectorId !== connectorId), payload]);
      if (connectorId === "portainer") setPortainerForm(current => ({ ...current, apiKey: "" }));
      if (connectorId === "unraid") setUnraidForm(current => ({ ...current, apiKey: "" }));
      if (payload.hasSecret) {
        showSuccess(`${connectorId} configuratie en secret opgeslagen.`);
      } else {
        showError(`${connectorId} configuratie opgeslagen, maar de API key ontbreekt nog.`);
      }
      await load();
    } catch (error) {
      const message = formatOperatorError(error, `${connectorId} opslaan mislukt.`);
      showError(message);
    } finally {
      setBusy(null);
    }
  };

  const updateOptionalConnectorForm = (connectorId: string, patch: Partial<OptionalConnectorForm>) => {
    setOptionalConnectorForms(previous => ({
      ...previous,
      [connectorId]: {
        ...(previous[connectorId] || emptyOptionalConnectorForm),
        ...patch,
      },
    }));
  };

  const saveOptionalConnector = async (connectorId: string) => {
    const form = optionalConnectorForms[connectorId] || emptyOptionalConnectorForm;
    const current = connectorSettings[connectorId];
    const url = cleanUrl(form.url);
    const identity = cleanText(form.identity);
    const apiKey = cleanText(form.apiKey);
    const missing = current?.missing || [];

    if (missing.some(field => field.endsWith("_URL")) && !url) {
      showError(`Vul de URL in voor ${connectorId}.`);
      return;
    }
    if (missing.some(field => field.endsWith("_IDENTITY")) && !identity) {
      showError(`Vul de identity/login in voor ${connectorId}.`);
      return;
    }
    if (!current?.hasSecret && missing.some(field => !field.endsWith("_URL") && !field.endsWith("_IDENTITY")) && !apiKey) {
      showError(`Vul de secret/token in voor ${connectorId}.`);
      return;
    }

    setBusy(`save-${connectorId}`);
    try {
      const payload = await appopsClient.updateConnectorSettings(connectorId, {
        url: url || undefined,
        identity: identity || undefined,
        verifyTls: form.verifyTls,
        outpostUrl: cleanUrl(form.outpostUrl) || undefined,
        expectEmbeddedOutpost: form.expectEmbeddedOutpost,
        apiKey,
      });
      setSaveFeedback(previous => ({
        ...previous,
        [connectorId]: buildConnectorSaveFeedback(connectorId, payload, Boolean(apiKey)),
      }));
      setTestResults(previous => {
        const next = { ...previous };
        delete next[connectorId];
        return next;
      });
      setSettings(previous => [...previous.filter(item => item.connectorId !== connectorId), payload]);
      updateOptionalConnectorForm(connectorId, { apiKey: "" });
      if (payload.hasSecret || !apiKey) {
        showSuccess(`${connectorId} configuratie opgeslagen.`);
      } else {
        showError(`${connectorId} configuratie opgeslagen, maar de secret ontbreekt nog.`);
      }
      await load();
    } catch (error) {
      const message = formatOperatorError(error, `${connectorId} opslaan mislukt.`);
      showError(message);
    } finally {
      setBusy(null);
    }
  };

  const testConnector = async (connectorId: string) => {
    setBusy(`test-${connectorId}`);
    try {
      const result = await appopsClient.testSetupConnector(connectorId);
      setTestResults(previous => ({ ...previous, [connectorId]: result }));
      setSaveFeedback(previous => {
        const next = { ...previous };
        delete next[connectorId];
        return next;
      });
      if (!result.success && !["portainer", "unraid"].includes(connectorId)) {
        beginOptionalConnectorEdit(connectorId);
      }
      if (result.success && !["portainer", "unraid"].includes(connectorId)) {
        setEditingOptionalConnectors(previous => ({ ...previous, [connectorId]: false }));
      }
      if (result.success) showSuccess(`${connectorId} verbonden.`);
      else if (result.status === "endpoint_error") showError("Portainer endpoint ID is niet bereikbaar. Controleer de Environment/Endpoint ID in Portainer.");
      else showError(result.status === "missing_config" ? `${connectorId} configuratie mist.` : result.message || `${connectorId} test mislukt.`);
    } catch (error) {
      const message = formatOperatorError(error, `${connectorId} test mislukt.`);
      showError(message);
    } finally {
      setBusy(null);
    }
  };

  const runDiscovery = async () => {
    setBusy("discovery");
    try {
      const result = await appopsClient.runInventoryDiscovery();
      setLastDiscovery(result);
      if (result.success) showSuccess(`Discovery afgerond: ${result.containersFound} containers.`);
      else showError(result.status === "missing_config" ? "Portainer configuratie ontbreekt." : "Discovery mislukt.");
      await load();
    } catch (error) {
      const message = formatOperatorError(error, "Discovery mislukt.");
      showError(message);
    } finally {
      setBusy(null);
    }
  };

  const toggleContainer = (id: string) => {
    setSelectedContainers(previous => ({ ...previous, [id]: !previous[id] }));
  };

  const setVisibleSelection = (checked: boolean) => {
    setSelectedContainers(previous => setVisibleActionableSelection(reviewWorkload.items, previous, checked));
  };

  const importSelected = async () => {
    const selected = reviewWorkload.items.filter(item => selectedContainers[item.id] && !["managed", "ignored"].includes(item.importStatus));
    setBusy("import-selected");
    for (const item of selected) {
      await appopsClient.importDiscoveredContainer(item.id);
    }
    setBusy(null);
    setSelectedContainers({});
    showSuccess(`${selected.length} app(s) geimporteerd met safe defaults.`);
    await load();
  };

  const ignoreSelected = async () => {
    const selected = reviewWorkload.items.filter(item => selectedContainers[item.id] && !["managed", "ignored"].includes(item.importStatus));
    setBusy("ignore-selected");
    for (const item of selected) {
      await appopsClient.ignoreDiscoveredContainer(item.id);
    }
    setBusy(null);
    setSelectedContainers({});
    showSuccess(`${selected.length} app(s) genegeerd.`);
    await load();
  };

  const ignoreContainer = async (id: string) => {
    setBusy(`ignore-${id}`);
    const result = await appopsClient.ignoreDiscoveredContainer(id);
    setBusy(null);
    if (result.success) showSuccess(result.message);
    else showError(result.message);
    await load();
  };

  const completeReview = async () => {
    setBusy("complete-review");
    try {
      const result = await appopsClient.completeInventoryReview();
      if (result.success) showSuccess(result.message || "Review afgerond.");
      else showError(result.message || "Review afronden mislukt.");
      await load();
    } catch (error) {
      const message = formatOperatorError(error, "Review afronden mislukt.");
      showError(message);
    } finally {
      setBusy(null);
    }
  };

  const bindCandidate = async (connectorId: string, candidate: ConnectorCandidate) => {
    setBusy(`bind-${candidate.discoveredContainerId}`);
    const result = await appopsClient.bindConnector(connectorId, candidate.discoveredContainerId);
    setBusy(null);
    if (result.success) showSuccess(`${candidate.displayName} gekoppeld.`);
    else showError(result.message);
    await load();
  };

  const unbind = async (connectorId: string, binding: ConnectorBinding) => {
    setBusy(`unbind-${binding.appId}`);
    const result = await appopsClient.unbindConnector(connectorId, binding.appId);
    setBusy(null);
    if (result.success) showSuccess(`${binding.appName} ontkoppeld.`);
    else showError(result.message);
    await load();
  };

  const copyYaml = async () => {
    const exportData = await appopsClient.getHomeAssistantExport();
    await navigator.clipboard.writeText(exportData.yaml);
    showSuccess("Home Assistant YAML gekopieerd.");
  };

  const reconcileSetup = async () => {
    setBusy("complete");
    try {
      const result = await appopsClient.reconcileSetup();
      setStatus(result.after);
      if (result.success) {
        showSuccess("Setup state gereconcilieerd: live-ready.");
      } else {
        showError(`Reconcile geblokkeerd: ${result.blockers.join(", ")}`);
      }
    } catch (error) {
      const message = formatOperatorError(error, "Setup reconcile mislukt.");
      showError(message);
    } finally {
      setBusy(null);
    }
  };

  const markComplete = async () => {
    if (!window.confirm("Markeer setup expliciet als voltooid? Optionele coverage mag ontbreken, maar required blockers blijven zichtbaar in status.")) return;
    setBusy("mark-complete");
    try {
      const result = await appopsClient.markSetupComplete();
      setStatus(result.status);
      showSuccess("Setup handmatig gemarkeerd als voltooid.");
    } catch (error) {
      const message = formatOperatorError(error, "Setup markeren mislukt.");
      showError(message);
    } finally {
      setBusy(null);
    }
  };

  const activateNextAction = (action: SetupNextActionView) => {
    setActiveStep(action.targetStep);
    const nextParams = new URLSearchParams(searchParams);
    nextParams.set("step", action.targetStep);
    if (action.connectorId) {
      beginOptionalConnectorEdit(action.connectorId);
      setHighlightedConnectorId(action.connectorId);
      nextParams.set("connector", action.connectorId);
      scrollToConnector(action.connectorId);
    } else {
      nextParams.delete("connector");
    }
    setSearchParams(nextParams, { replace: false });
  };

  const renderConnectorFeedback = (feedback: SetupConnectorFeedback, summary?: Record<string, unknown>) => (
    <div className={cn(
      "rounded border p-3 text-sm",
      feedback.tone === "success" && "border-emerald-500/20 bg-emerald-500/10 text-emerald-300",
      feedback.tone === "warning" && "border-amber-500/20 bg-amber-500/10 text-amber-300",
      feedback.tone === "error" && "border-rose-500/20 bg-rose-500/10 text-rose-300",
    )}>
      <div className="flex items-start gap-2">
        {feedback.tone === "success" ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" /> : <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />}
        <div className="min-w-0">
          <p className="font-semibold">{feedback.title}</p>
          <p className="mt-1 break-words text-xs">{feedback.description}</p>
          {feedback.requiredFields.length ? <p className="mt-1 text-xs">Required: {feedback.requiredFields.join(", ")}</p> : null}
        </div>
      </div>
      {summary ? <pre className="mt-2 overflow-x-auto rounded bg-slate-950/60 p-2 text-[10px] text-slate-300">{JSON.stringify(summary, null, 2)}</pre> : null}
    </div>
  );

  const renderConnectorForm = (connectorId: "portainer" | "unraid", form: ConnectorForm, setForm: (value: ConnectorForm) => void) => {
    const current = connectorSettings[connectorId];
    const result = testResults[connectorId];
    const saved = saveFeedback[connectorId];
    return (
      <div className="space-y-5">
        {current?.hasSecret && (
          <div className="flex items-center gap-2 rounded border border-emerald-500/20 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300">
            <EyeOff className="h-4 w-4" /> Secret opgeslagen: {current.secretRef || "connector secret"}{current.secretStatus?.lastUpdated ? ` · ${new Date(current.secretStatus.lastUpdated).toLocaleString()}` : ""}. Waarde wordt niet teruggestuurd.
          </div>
        )}
        {current?.missing?.length ? (
          <div className="rounded border border-amber-500/20 bg-amber-500/10 p-3 text-xs text-amber-300">
            Mist: {current.missing.join(", ")}
          </div>
        ) : null}
        <div className="grid gap-4 lg:grid-cols-2">
          <label className="space-y-2">
            <span className="text-[10px] font-bold uppercase text-slate-500">{connectorId === "portainer" ? "Portainer URL" : "Unraid URL"}</span>
            <Input value={form.url} onChange={event => setForm({ ...form, url: event.target.value })} className="border-slate-800 bg-slate-950" placeholder="http://server.local" />
          </label>
          {connectorId === "portainer" && (
            <label className="space-y-2">
              <span className="text-[10px] font-bold uppercase text-slate-500">Endpoint ID</span>
              <Input value={form.endpointId} onChange={event => setForm({ ...form, endpointId: event.target.value })} className="border-slate-800 bg-slate-950" placeholder="1" />
              <span className="block text-[10px] leading-4 text-slate-500">Meestal 1. In Portainer vind je dit bij Environments; de API key moet toegang hebben tot die environment.</span>
            </label>
          )}
          <label className="space-y-2">
            <span className="text-[10px] font-bold uppercase text-slate-500">API key</span>
            <Input type="password" value={form.apiKey} onChange={event => setForm({ ...form, apiKey: event.target.value })} className="border-slate-800 bg-slate-950" placeholder={current?.hasSecret ? "Nieuwe key optioneel" : "API key"} />
          </label>
          <div className="flex items-center justify-between rounded border border-slate-800 bg-slate-950 px-4 py-3">
            <div>
              <p className="text-xs font-bold text-slate-300">Verify TLS</p>
              <p className="text-[10px] text-slate-500">Gebruik alleen uit voor self-signed lab endpoints.</p>
            </div>
            <Switch checked={form.verifyTls} onCheckedChange={checked => setForm({ ...form, verifyTls: checked })} />
          </div>
        </div>
        {saved && renderConnectorFeedback(saved)}
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => saveConnector(connectorId)} disabled={busy === `save-${connectorId}`} className="bg-blue-600 hover:bg-blue-500">
            {busy === `save-${connectorId}` && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Save
          </Button>
          <Button onClick={() => testConnector(connectorId)} disabled={busy === `test-${connectorId}`} variant="outline" className="border-slate-800 bg-slate-900">
            {busy === `test-${connectorId}` ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <RefreshCw className="mr-2 h-4 w-4" />} Test connection
          </Button>
        </div>
        {result && renderConnectorFeedback(buildConnectorTestFeedback(connectorId, result), result.summary)}
      </div>
    );
  };

  const renderOptionalConnectorConfig = (connector: Connector) => {
    if (["portainer", "unraid"].includes(connector.id)) {
      return (
        <div className="rounded border border-slate-800 bg-slate-950 p-3 text-xs text-slate-500">
          Basisconfiguratie staat in de aparte {connector.id === "portainer" ? "Portainer" : "Unraid"} stap hierboven.
        </div>
      );
    }

    const current = connectorSettings[connector.id];
    const form = optionalConnectorForms[connector.id] || emptyOptionalConnectorForm;
    const result = testResults[connector.id];
    const saved = saveFeedback[connector.id];
    const showIdentity = connector.id === "nginx_proxy_manager";
    const showOutpost = connector.id === "authentik";
    const missing = current?.missing || [];
    const isEditing = Boolean(editingOptionalConnectors[connector.id]);
    const hasFailedTest = Boolean(result && !result.success);
    const needsConfig = isEditing || connector.status === "missing_config" || missing.length > 0 || hasFailedTest;

    if (!needsConfig) {
      return (
        <div className="space-y-3 rounded border border-slate-800 bg-slate-950/70 p-3">
          <div className="flex flex-col gap-2 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <p className="text-xs font-bold uppercase text-slate-400">Connector status</p>
              <p className="text-[11px] text-slate-500">Configuratie is aanwezig. Gebruik test om live bereikbaarheid te controleren.</p>
            </div>
            {current?.hasSecret && (
              <span className="inline-flex items-center rounded border border-emerald-500/20 bg-emerald-500/10 px-2 py-1 text-[10px] font-bold uppercase text-emerald-300">
                <EyeOff className="mr-1 h-3 w-3" /> secret opgeslagen
              </span>
            )}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => beginOptionalConnectorEdit(connector.id)} variant="outline" className="border-slate-800 bg-slate-950">
              Wijzig configuratie
            </Button>
            <Button size="sm" onClick={() => testConnector(connector.id)} disabled={busy === `test-${connector.id}`} variant="outline" className="border-slate-800 bg-slate-950">
              {busy === `test-${connector.id}` ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <RefreshCw className="mr-2 h-4 w-4" />} Test connector
            </Button>
          </div>
          {saved && renderConnectorFeedback(saved)}
          {result && renderConnectorFeedback(buildConnectorTestFeedback(connector.id, result), result.summary)}
        </div>
      );
    }

    return (
      <div className="space-y-3 rounded border border-slate-800 bg-slate-950/70 p-3">
        <div className="flex flex-col gap-2 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <p className="text-xs font-bold uppercase text-slate-400">Connector configuratie</p>
            <p className="text-[11px] text-slate-500">Vul hier URL en secret in. Waarden worden write-only opgeslagen en niet teruggestuurd.</p>
          </div>
          {current?.hasSecret && (
            <span className="inline-flex items-center rounded border border-emerald-500/20 bg-emerald-500/10 px-2 py-1 text-[10px] font-bold uppercase text-emerald-300">
              <EyeOff className="mr-1 h-3 w-3" /> secret opgeslagen
            </span>
          )}
        </div>
        <div className="grid gap-3 lg:grid-cols-2">
          <label className="space-y-1">
            <span className="text-[10px] font-bold uppercase text-slate-500">{connectorUrlLabel(connector.id)}</span>
            <Input value={form.url} onChange={event => updateOptionalConnectorForm(connector.id, { url: event.target.value })} className="border-slate-800 bg-slate-950" placeholder="http://service.local:port" />
          </label>
          {showIdentity && (
            <label className="space-y-1">
              <span className="text-[10px] font-bold uppercase text-slate-500">Identity / login</span>
              <Input value={form.identity} onChange={event => updateOptionalConnectorForm(connector.id, { identity: event.target.value })} className="border-slate-800 bg-slate-950" placeholder="email of username" />
            </label>
          )}
          <label className="space-y-1">
            <span className="text-[10px] font-bold uppercase text-slate-500">{connectorSecretLabel(connector.id)}</span>
            <Input type="password" value={form.apiKey} onChange={event => updateOptionalConnectorForm(connector.id, { apiKey: event.target.value })} className="border-slate-800 bg-slate-950" placeholder={current?.hasSecret ? "Nieuwe secret optioneel" : connectorSecretLabel(connector.id)} />
            <span className="block text-[10px] leading-4 text-slate-500">{connectorSecretHelp(connector.id)}</span>
          </label>
          <div className="flex items-center justify-between rounded border border-slate-800 bg-slate-950 px-3 py-2">
            <div>
              <p className="text-xs font-bold text-slate-300">Verify TLS</p>
              <p className="text-[10px] text-slate-500">Uit voor self-signed lab endpoints.</p>
            </div>
            <Switch checked={form.verifyTls} onCheckedChange={checked => updateOptionalConnectorForm(connector.id, { verifyTls: checked })} />
          </div>
          {showOutpost && (
            <>
              <label className="space-y-1">
                <span className="text-[10px] font-bold uppercase text-slate-500">Outpost URL optioneel</span>
                <Input value={form.outpostUrl} onChange={event => updateOptionalConnectorForm(connector.id, { outpostUrl: event.target.value })} className="border-slate-800 bg-slate-950" placeholder="https://auth.example/outpost.goauthentik.io" />
              </label>
              <div className="flex items-center justify-between rounded border border-slate-800 bg-slate-950 px-3 py-2">
                <div>
                  <p className="text-xs font-bold text-slate-300">Embedded outpost verwacht</p>
                  <p className="text-[10px] text-slate-500">Alleen aanzetten als je die topologie gebruikt.</p>
                </div>
                <Switch checked={form.expectEmbeddedOutpost} onCheckedChange={checked => updateOptionalConnectorForm(connector.id, { expectEmbeddedOutpost: checked })} />
              </div>
            </>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={() => saveOptionalConnector(connector.id)} disabled={busy === `save-${connector.id}`} className="bg-blue-600 hover:bg-blue-500">
            {busy === `save-${connector.id}` && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Save config
          </Button>
          {isEditing && missing.length === 0 && !hasFailedTest && (
            <Button size="sm" onClick={() => setEditingOptionalConnectors(previous => ({ ...previous, [connector.id]: false }))} variant="outline" className="border-slate-800 bg-slate-950">
              Sluit configuratie
            </Button>
          )}
          <Button size="sm" onClick={() => testConnector(connector.id)} disabled={busy === `test-${connector.id}`} variant="outline" className="border-slate-800 bg-slate-950">
            {busy === `test-${connector.id}` ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <RefreshCw className="mr-2 h-4 w-4" />} Test connector
          </Button>
        </div>
        {saved && renderConnectorFeedback(saved)}
        {result && renderConnectorFeedback(buildConnectorTestFeedback(connector.id, result), result.summary)}
      </div>
    );
  };

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Configuration runway</p>
          <div className="flex flex-wrap items-center gap-3">
            <h2>{setupVisuallyComplete ? "Setup voltooid / Live ready" : "First Run Setup"}</h2>
            {setupVisuallyComplete && (
              <span className="inline-flex items-center rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-xs font-bold uppercase text-emerald-300">
                <CheckCircle2 className="mr-1 h-3 w-3" /> Live ready
              </span>
            )}
          </div>
          <p className="mt-1 text-sm text-slate-400">
            {setupVisuallyComplete
              ? "Required setup is afgerond. Optionele connectorcoverage kan later worden aangevuld."
              : "Activeer AppOps discovery-first, read-only en safe-by-default."}
          </p>
          {coveragePartial && (
            <p className="mt-2 text-sm text-amber-300">
              Partial coverage: {status?.missingOptionalSources.join(", ") || "optionele bronnen"} ontbreekt nog, maar blokkeert live gebruik niet.
            </p>
          )}
          {!setupVisuallyComplete && status?.blockers?.length ? (
            <p className="mt-2 text-sm text-rose-300">Required blockers: {status.blockers.join(", ")}</p>
          ) : null}
        </div>
        <div className="flex gap-2">
          <Link to="/">
            <Button variant="outline" className="border-slate-800 bg-slate-900">Naar overzicht</Button>
          </Link>
          <Button onClick={reconcileSetup} disabled={busy === "complete" || setupVisuallyComplete} className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-80">
            {busy === "complete" ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : setupVisuallyComplete ? <CheckCircle2 className="mr-2 h-4 w-4" /> : null}
            {setupVisuallyComplete ? "Setup afgerond" : "Reconcile setup state"}
          </Button>
        </div>
      </div>

      <Card className="border-slate-800 bg-slate-900/50">
        <CardHeader><CardTitle>Autonomous deployment readiness</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          <p className="text-sm text-slate-400">Deze status staat los van algemene gateway-health: een groen platform is pas enrollment-ready wanneer controller, secret store, TLS en identity werkelijk begrensd kunnen provisionen.</p>
          {enrollmentCapabilities ? <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3">{Object.entries(enrollmentCapabilities).filter(([, value]) => typeof value === "object" && value !== null && "status" in value).map(([name, value]) => {
            const capability = value as { status: string; blockerCode?: string };
            const ready = capability.status === "ready";
            return <div key={name} className={cn("rounded border p-3 text-xs", ready ? "border-emerald-500/20 bg-emerald-500/5 text-emerald-100" : "border-amber-500/20 bg-amber-500/5 text-amber-100")}><p className="font-bold">{name}</p><p className="mt-1">{ready ? "Ready" : capability.blockerCode || capability.status}</p></div>;
          })}</div> : <p className="text-sm text-amber-300">Enrollment readiness is niet beschikbaar. Controleer de operatorverbinding en de deployment controller.</p>}
          <Button asChild variant="outline" className="border-slate-800 bg-slate-950"><Link to="/deployments">Open deployment control plane</Link></Button>
        </CardContent>
      </Card>

      {nextActionViews.length > 0 && (
        <Card className="signal-rail border-amber-500/20 bg-amber-500/10 [&:before]:bg-amber-500">
          <CardContent className="space-y-3 p-4">
            <div>
              <p className="text-sm font-bold text-amber-100">Volgende acties</p>
              <p className="text-xs text-amber-100/70">Required acties blokkeren live-ready; optionele connectorcoverage kan je gefaseerd aanvullen.</p>
            </div>
            <div className="grid gap-2 lg:grid-cols-2">
              {nextActionViews.map(action => (
                <button
                  key={action.id}
                  type="button"
                  onClick={() => activateNextAction(action)}
                  className={cn(
                    "rounded border p-3 text-left transition-colors hover:border-blue-400/50 hover:bg-blue-500/10",
                    action.tone === "required"
                      ? "border-rose-500/30 bg-rose-500/10 text-rose-100"
                      : "border-amber-500/20 bg-slate-950/60 text-amber-100"
                  )}
                >
                  <span className="flex items-center justify-between gap-3 text-sm font-bold">
                    {action.label}
                    <ArrowRight className="h-4 w-4 shrink-0 opacity-70" />
                  </span>
                  <span className="mt-1 block text-xs opacity-80">{action.description}</span>
                  <span className="mt-2 block text-[10px] uppercase tracking-wider opacity-60">
                    {action.required ? "required" : "optional"} - open {action.connectorId ? "connectorconfig" : action.targetStep}
                  </span>
                </button>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      {setupContextAlert && (
        <Card className={cn(setupContextAlert.tone === "warning" ? "border-amber-500/20 bg-amber-500/10" : "border-rose-500/20 bg-rose-500/10")}>
          <CardContent className={cn("flex flex-col gap-3 p-4 text-sm sm:flex-row sm:items-start sm:justify-between", setupContextAlert.tone === "warning" ? "text-amber-100" : "text-rose-100")}>
            <div className="flex items-start gap-3">
              <AlertCircle className={cn("mt-0.5 h-5 w-5", setupContextAlert.tone === "warning" ? "text-amber-300" : "text-rose-300")} />
              <div>
                <p className="font-bold">{setupContextAlert.title}</p>
                <p className={cn("mt-1 text-xs", setupContextAlert.tone === "warning" ? "text-amber-100/80" : "text-rose-100/80")}>{setupContextAlert.description}</p>
              </div>
            </div>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={setupContextAlert.partial ? retryConnectorContext : load}
              disabled={connectorContextLoading}
              className={cn("border-slate-800 bg-slate-950", setupContextAlert.tone === "warning" ? "text-amber-100" : "text-rose-100")}
            >
              {connectorContextLoading ? <Loader2 className="mr-2 h-3 w-3 animate-spin" /> : <RefreshCw className="mr-2 h-3 w-3" />}
              {setupContextAlert.retryLabel}
            </Button>
          </CardContent>
        </Card>
      )}

      <div className="grid overflow-hidden rounded-md border border-slate-800 bg-slate-900 sm:grid-cols-2 lg:grid-cols-4">
        {(status?.steps || []).map(step => (
          <button key={step.id} onClick={() => setActiveStep(step.id === "review" ? "review" : step.id)} className={cn("min-h-14 border-b border-r px-3 py-2 text-left text-xs transition-colors", statusClass[step.status])}>
            <span className="block font-bold">{step.label}</span>
            <span className="font-mono text-[9px] uppercase">{step.status}{step.required ? " - required" : " - optional"}</span>
          </button>
        ))}
      </div>

      <Tabs value={activeStep} onValueChange={setActiveStep} className="space-y-6">
        <TabsList className="flex h-auto flex-wrap justify-start border border-slate-800 bg-slate-900">
          {stepOrder.map(step => <TabsTrigger key={step} value={step}>{step}</TabsTrigger>)}
        </TabsList>

        <TabsContent value="welcome">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardContent className="space-y-5 p-6">
              <div className="flex items-start gap-4">
                <ShieldCheck className="mt-1 h-8 w-8 text-blue-400" />
                <div>
                  <h3 className="text-xl font-bold text-white">Veilig starten</h3>
                  <p className="mt-2 max-w-3xl text-sm leading-relaxed text-slate-400">
                    AppOps Gateway gebruikt Portainer voor container discovery en Unraid API voor hoststatus. Alles start read-only en safe-by-default: geen Docker socket, geen automatische restarts, geen destructive actions en voice blijft uit totdat jij het expliciet configureert.
                  </p>
                </div>
              </div>
              <div className="grid gap-4 md:grid-cols-4">
                <div className="rounded border border-slate-800 bg-slate-950 p-4"><p className="text-2xl font-bold text-white">{status?.summary.containersDiscovered ?? 0}</p><p className="text-[10px] uppercase text-slate-500">containers</p></div>
                <div className="rounded border border-slate-800 bg-slate-950 p-4"><p className="text-2xl font-bold text-white">{status?.summary.appsManaged ?? 0}</p><p className="text-[10px] uppercase text-slate-500">managed apps</p></div>
                <div className="rounded border border-slate-800 bg-slate-950 p-4"><p className="text-2xl font-bold text-white">{status?.summary.appsNeedReview ?? 0}</p><p className="text-[10px] uppercase text-slate-500">open inventory review</p></div>
                <div className="rounded border border-slate-800 bg-slate-950 p-4"><p className="text-2xl font-bold text-white">{status?.summary.connectorsMissingConfig ?? 0}</p><p className="text-[10px] uppercase text-slate-500">missing config</p></div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="portainer">
          <Card className="border-slate-800 bg-slate-900/50"><CardHeader><CardTitle>Portainer Connectie</CardTitle></CardHeader><CardContent>{renderConnectorForm("portainer", portainerForm, setPortainerForm)}</CardContent></Card>
        </TabsContent>

        <TabsContent value="unraid">
          <Card className="border-slate-800 bg-slate-900/50"><CardHeader><CardTitle>Unraid Connectie</CardTitle></CardHeader><CardContent>{renderConnectorForm("unraid", unraidForm, setUnraidForm)}</CardContent></Card>
        </TabsContent>

        <TabsContent value="discovery">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardContent className="space-y-5 p-6">
              <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
                <div>
                  <h3 className="text-lg font-bold text-white">Run Discovery</h3>
                  <p className="text-sm text-slate-400">Leest containers via Portainer. Er wordt niets herstart, verwijderd of gedeployed.</p>
                </div>
                <Button onClick={runDiscovery} disabled={busy === "discovery"} className="bg-blue-600 hover:bg-blue-500">
                  {busy === "discovery" ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Play className="mr-2 h-4 w-4" />} Run Discovery
                </Button>
              </div>
              {lastDiscovery && (
                <div className={cn("rounded border p-3 text-sm", lastDiscovery.success ? "border-emerald-500/20 bg-emerald-500/10 text-emerald-300" : "border-rose-500/20 bg-rose-500/10 text-rose-300")}>
                  {lastDiscovery.status}: {lastDiscovery.containersFound} containers gevonden.
                </div>
              )}
              <div className="grid gap-4 md:grid-cols-4">
                <div className="rounded border border-slate-800 bg-slate-950 p-4"><p className="text-2xl font-bold text-white">{containers.length}</p><p className="text-[10px] uppercase text-slate-500">classified</p></div>
                <div className="rounded border border-slate-800 bg-slate-950 p-4"><p className="text-2xl font-bold text-white">{discoverySummary.unknown}</p><p className="text-[10px] uppercase text-slate-500">unknown</p></div>
                <div className="rounded border border-slate-800 bg-slate-950 p-4"><p className="text-2xl font-bold text-white">{discoverySummary.protectedSuggestions}</p><p className="text-[10px] uppercase text-slate-500">protected</p></div>
                <div className="rounded border border-slate-800 bg-slate-950 p-4"><p className="text-2xl font-bold text-white">{discoverySummary.connectorCandidates}</p><p className="text-[10px] uppercase text-slate-500">connector candidates</p></div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="review">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader className="space-y-5">
              <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
                <div>
                  <CardTitle>Review Apps</CardTitle>
                  <p className="mt-1 text-sm text-slate-400">Prioriteit: reviewbare, high-risk, protected en unknown containers eerst.</p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button onClick={importSelected} disabled={busy === "import-selected" || reviewSelection.selectedVisibleActionable === 0} className="bg-emerald-600 hover:bg-emerald-500">
                    <Import className="mr-2 h-4 w-4" /> Import selected
                  </Button>
                  <Button onClick={ignoreSelected} disabled={busy === "ignore-selected" || reviewSelection.selectedVisibleActionable === 0} variant="outline" className="border-slate-800 bg-slate-950">
                    {busy === "ignore-selected" ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null} Ignore selected
                  </Button>
                  <Button onClick={completeReview} disabled={busy === "complete-review"} variant="outline" className="border-slate-800 bg-slate-950">
                    {busy === "complete-review" ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <CheckCircle2 className="mr-2 h-4 w-4" />} Mark all reviewed
                  </Button>
                </div>
              </div>

              <div className="grid gap-3 md:grid-cols-5">
                <div className="rounded border border-slate-800 bg-slate-950 p-3"><p className="text-xl font-bold text-white">{reviewWorkload.summary.total}</p><p className="text-[10px] font-bold uppercase text-slate-500">totaal</p></div>
                <div className="rounded border border-blue-500/20 bg-blue-500/10 p-3"><p className="text-xl font-bold text-blue-100">{reviewWorkload.summary.actionable}</p><p className="text-[10px] font-bold uppercase text-blue-300">te reviewen</p></div>
                <div className="rounded border border-amber-500/20 bg-amber-500/10 p-3"><p className="text-xl font-bold text-amber-100">{reviewWorkload.summary.protected}</p><p className="text-[10px] font-bold uppercase text-amber-300">protected</p></div>
                <div className="rounded border border-rose-500/20 bg-rose-500/10 p-3"><p className="text-xl font-bold text-rose-100">{reviewWorkload.summary.highRisk}</p><p className="text-[10px] font-bold uppercase text-rose-300">high risk</p></div>
                <div className="rounded border border-slate-700 bg-slate-950 p-3"><p className="text-xl font-bold text-white">{reviewWorkload.summary.unknown}</p><p className="text-[10px] font-bold uppercase text-slate-500">unknown</p></div>
              </div>

              <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
                <div className="relative max-w-xl flex-1">
                  <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                  <Input value={reviewQuery} onChange={event => setReviewQuery(event.target.value)} className="border-slate-800 bg-slate-950 pl-9" placeholder="Zoek naam, type, categorie of connector" />
                </div>
                <div className="flex flex-wrap gap-2">
                  {reviewFilters.map(filter => (
                    <Button key={filter.id} type="button" size="sm" variant="outline" onClick={() => setReviewFilter(filter.id)} className={cn("border-slate-800 bg-slate-950 text-slate-300 hover:bg-slate-800", reviewFilter === filter.id && "border-blue-500/50 bg-blue-500/10 text-blue-100")}>
                      {filter.label}
                    </Button>
                  ))}
                </div>
              </div>
              <div className="flex flex-col gap-3 rounded border border-slate-800 bg-slate-950 p-3 text-xs text-slate-400 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <span className="font-bold text-slate-200">{reviewSelection.selectedVisibleActionable}</span> van <span className="font-bold text-slate-200">{reviewSelection.visibleActionableIds.length}</span> zichtbare reviewbare items geselecteerd.
                  {reviewSelection.selectedTotal > reviewSelection.selectedVisibleActionable && (
                    <span className="ml-1 text-slate-500">({reviewSelection.selectedTotal - reviewSelection.selectedVisibleActionable} buiten huidige filter blijft geselecteerd)</span>
                  )}
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button type="button" size="sm" variant="outline" onClick={() => setVisibleSelection(true)} disabled={!reviewSelection.hasVisibleActionable || reviewSelection.allVisibleActionableSelected} className="border-slate-800 bg-slate-900">
                    Selecteer zichtbaar
                  </Button>
                  <Button type="button" size="sm" variant="outline" onClick={() => setVisibleSelection(false)} disabled={reviewSelection.selectedVisibleActionable === 0} className="border-slate-800 bg-slate-900">
                    Clear zichtbaar
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent className="overflow-x-auto p-0">
              <table className="w-full min-w-[920px] text-left">
                <thead className="border-b border-slate-800 bg-slate-950">
                  <tr>
                    <th className="px-4 py-3 text-[10px] uppercase text-slate-500">Select</th>
                    <th className="px-4 py-3 text-[10px] uppercase text-slate-500">Container</th>
                    <th className="px-4 py-3 text-[10px] uppercase text-slate-500">Type</th>
                    <th className="px-4 py-3 text-[10px] uppercase text-slate-500">Risk</th>
                    <th className="px-4 py-3 text-[10px] uppercase text-slate-500">Confidence</th>
                    <th className="px-4 py-3 text-[10px] uppercase text-slate-500">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {reviewWorkload.items.map(container => (
                    <tr key={container.id} className="border-b border-slate-800">
                      <td className="px-4 py-3"><Checkbox checked={Boolean(selectedContainers[container.id])} onCheckedChange={() => toggleContainer(container.id)} disabled={["managed", "ignored"].includes(container.importStatus)} /></td>
                      <td className="px-4 py-3"><p className="text-sm font-semibold text-slate-200">{container.displayName}</p><p className="text-[10px] text-slate-500">{container.name} · {container.importStatus}</p>{container.protected && <p className="mt-1 text-[10px] text-amber-300">protected default</p>}</td>
                      <td className="px-4 py-3 text-xs text-slate-300">{container.suggestedAppType}<span className="block text-[10px] text-slate-500">{container.suggestedCategory}</span></td>
                      <td className="px-4 py-3"><RiskBadge level={container.suggestedCriticality} /></td>
                      <td className="px-4 py-3 text-xs text-slate-300">{Math.round(container.confidence * 100)}%<span className="block max-w-[240px] truncate text-[10px] text-slate-500">{container.reasons.join(", ")}</span></td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap gap-2">
                          <Button size="sm" onClick={() => appopsClient.importDiscoveredContainer(container.id).then(load)} disabled={container.importStatus === "managed"} className="bg-emerald-600 hover:bg-emerald-500">Import</Button>
                          <Button size="sm" onClick={() => appopsClient.importDiscoveredContainer(container.id).then(load)} variant="outline" className="border-slate-800 bg-slate-950">Keep generic</Button>
                          <Button size="sm" onClick={() => ignoreContainer(container.id)} disabled={container.importStatus === "ignored"} variant="outline" className="border-slate-800 bg-slate-950">Ignore</Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {reviewWorkload.items.length === 0 && (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-sm text-slate-500">
                        Geen containers voor deze filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="connectors">
          <div className="space-y-4">
            <div className="rounded border border-blue-500/20 bg-blue-500/10 p-4 text-sm text-blue-100">
              Vul eerst de connectorconfiguratie in en test die. Bind daarna alleen containers die nog niet gekoppeld zijn; bestaande bindings staan apart onderaan.
            </div>
            <div className="grid gap-4 xl:grid-cols-2">
              {connectors.map(connector => {
                const connectorBindings = bindings[connector.id] || [];
                const boundContainerIds = new Set(connectorBindings.map(binding => binding.containerId));
                const boundAppIds = new Set(connectorBindings.map(binding => binding.appId));
                const availableCandidates = (candidates[connector.id] || []).filter(candidate => (
                  !boundContainerIds.has(candidate.containerId) && !boundAppIds.has(candidate.suggestedAppId)
                ));
                const hiddenBoundCandidates = Math.max((candidates[connector.id] || []).length - availableCandidates.length, 0);
                return (
                  <Card
                    key={connector.id}
                    id={`setup-connector-${connector.id}`}
                    className={cn(
                      "scroll-mt-28 border-slate-800 bg-slate-900/50 transition-colors",
                      highlightedConnectorId === connector.id && "border-blue-400/60 bg-blue-500/10 shadow-[0_0_0_1px_rgba(96,165,250,0.25)]"
                    )}
                  >
                    <CardHeader className="flex flex-row items-center justify-between">
                      <CardTitle>{connector.name}</CardTitle>
                      <StatusChip status={connector.status === "connected" ? "healthy" : connector.status === "missing_config" ? "missing_config" : "warning"} />
                    </CardHeader>
                    <CardContent className="space-y-4">
                      {(connectorSettings[connector.id]?.missing || []).length > 0 && (
                        <div className="rounded border border-amber-500/20 bg-amber-500/10 p-3 text-xs text-amber-300">
                          Missing: {connectorSettings[connector.id].missing.join(", ")}
                        </div>
                      )}
                      {renderOptionalConnectorConfig(connector)}
                      <div className="space-y-2">
                        <div className="flex items-center justify-between">
                          <p className="text-[10px] font-bold uppercase text-slate-500">Nog te binden containers</p>
                          {hiddenBoundCandidates > 0 && <span className="text-[10px] text-slate-500">{hiddenBoundCandidates} al gebonden verborgen</span>}
                        </div>
                        {availableCandidates.map(candidate => (
                          <div key={candidate.discoveredContainerId} className="flex items-center justify-between rounded border border-slate-800 bg-slate-950 p-3">
                            <div><p className="text-sm font-semibold text-slate-200">{candidate.displayName}</p><p className="text-[10px] text-slate-500">{candidate.containerName} - {candidate.connectorStatus}</p></div>
                            <Button size="sm" onClick={() => bindCandidate(connector.id, candidate)} disabled={busy === `bind-${candidate.discoveredContainerId}`} className="bg-blue-600 hover:bg-blue-500"><Link2 className="mr-2 h-4 w-4" /> Bind</Button>
                          </div>
                        ))}
                        {availableCandidates.length === 0 && <p className="rounded border border-slate-800 bg-slate-950 p-3 text-xs text-slate-500">Geen open bind-candidates.</p>}
                      </div>
                      <div className="space-y-2">
                        <p className="text-[10px] font-bold uppercase text-slate-500">Al gebonden apps</p>
                        {connectorBindings.map(binding => (
                          <div key={binding.mappingId} className="flex items-center justify-between rounded border border-slate-800 bg-slate-950 p-3">
                            <div><p className="text-sm font-semibold text-slate-200">{binding.appName}</p><p className="text-[10px] text-slate-500">{binding.containerName}</p></div>
                            <Button size="sm" onClick={() => unbind(connector.id, binding)} variant="outline" className="border-slate-800 bg-slate-900"><Unlink2 className="mr-2 h-4 w-4" /> Unbind</Button>
                          </div>
                        ))}
                        {connectorBindings.length === 0 && <p className="rounded border border-slate-800 bg-slate-950 p-3 text-xs text-slate-500">Nog geen bindings.</p>}
                      </div>
                    </CardContent>
                  </Card>
                );
              })}
            </div>
          </div>
        </TabsContent>
        <TabsContent value="voice">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardContent className="space-y-5 p-6">
              <div className="rounded border border-blue-500/20 bg-blue-500/10 p-4 text-sm text-blue-200">
                Voice blijft disabled by default. De YAML bevat alleen safe, policy-gegate endpoints en destructive actions blijven geblokkeerd.
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                <div className="rounded border border-slate-800 bg-slate-950 p-4 text-sm text-slate-300">
                  <p className="text-xs font-bold uppercase tracking-wider text-slate-500">APP_OPS_VOICE_TOKEN</p>
                  <p className="mt-2">Home Assistant gebruikt dit token om AppOps voice/rest_commands aan te roepen.</p>
                </div>
                <div className="rounded border border-slate-800 bg-slate-950 p-4 text-sm text-slate-300">
                  <p className="text-xs font-bold uppercase tracking-wider text-slate-500">HOME_ASSISTANT_TOKEN</p>
                  <p className="mt-2">AppOps gebruikt dit aparte token om Home Assistant notify-meldingen te sturen.</p>
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button onClick={copyYaml} className="bg-blue-600 hover:bg-blue-500"><Copy className="mr-2 h-4 w-4" /> Copy YAML</Button>
                <Button asChild variant="outline" className="border-slate-800 bg-slate-900">
                  <Link to="/notifications"><Link2 className="mr-2 h-4 w-4" /> Notification channel</Link>
                </Button>
              </div>
              {status?.steps.find(step => step.id === "voice")?.status === "warning" && (
                <div className="flex items-center gap-2 rounded border border-amber-500/20 bg-amber-500/10 p-3 text-xs text-amber-300">
                  <AlertCircle className="h-4 w-4" /> {voiceWarningText}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="complete">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardContent className="space-y-5 p-6">
              <h3 className="text-xl font-bold text-white">Setup Summary</h3>
              <div className="grid gap-4 md:grid-cols-4">
                <div className="rounded border border-slate-800 bg-slate-950 p-4"><p className="text-2xl font-bold text-white">{status?.summary.containersDiscovered ?? 0}</p><p className="text-[10px] uppercase text-slate-500">containers discovered</p></div>
                <div className="rounded border border-slate-800 bg-slate-950 p-4"><p className="text-2xl font-bold text-white">{status?.summary.appsManaged ?? mappings.length}</p><p className="text-[10px] uppercase text-slate-500">managed apps</p></div>
                <div className="rounded border border-slate-800 bg-slate-950 p-4"><p className="text-2xl font-bold text-white">{Object.values(bindings).reduce((sum, items) => sum + items.length, 0)}</p><p className="text-[10px] uppercase text-slate-500">connectors bound</p></div>
                <div className="rounded border border-slate-800 bg-slate-950 p-4"><p className="text-2xl font-bold text-white">{status?.summary.connectorsMissingConfig ?? 0}</p><p className="text-[10px] uppercase text-slate-500">missing config</p></div>
              </div>
              {status?.blockers?.length ? (
                <div className="rounded border border-rose-500/20 bg-rose-500/10 p-3 text-xs text-rose-200">
                  Required blockers: {status.blockers.join(", ")}
                </div>
              ) : null}
              {coveragePartial && (
                <div className="rounded border border-amber-500/20 bg-amber-500/10 p-3 text-xs text-amber-200">
                  Optional coverage ontbreekt: {status?.missingOptionalSources.join(", ")}. Dit blokkeert live-ready niet.
                </div>
              )}
              <div className="flex flex-wrap gap-2">
                <Button onClick={reconcileSetup} disabled={busy === "complete" || setupVisuallyComplete} className="bg-emerald-600 hover:bg-emerald-500 disabled:opacity-80">
                  {busy === "complete" && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Reconcile setup state
                </Button>
                {showManualCompleteFallback && (
                  <Button onClick={markComplete} disabled={busy === "mark-complete"} variant="outline" className="border-amber-500/30 bg-amber-500/10 text-amber-200 hover:bg-amber-500/20">
                    {busy === "mark-complete" && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Manual recovery complete
                  </Button>
                )}
              </div>
              {showManualCompleteFallback && (
                <p className="text-xs text-amber-300">
                  Alleen gebruiken als alle required stappen groen zijn maar de automatische reconcile-state niet meekomt.
                </p>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
};

export default Setup;
