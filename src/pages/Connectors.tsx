import { useCallback, useEffect, useMemo, useState } from "react";
import { Activity, AlertCircle, Box, CheckCircle2, Link2, Loader2, Lock, RefreshCw, Server, Settings, Shield, Unlink2, Unplug, XCircle } from "lucide-react";
import { appopsClient } from "@/api/appopsClient";
import { Connector, ConnectorBinding, ConnectorCandidate, SetupStatus } from "@/types/appops";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { cn } from "@/lib/utils";
import { showError, showSuccess } from "@/utils/toast";
import { Link } from "react-router-dom";
import { buildConnectorConfigLink } from "@/lib/connectorConfigLink";
import { buildConnectorDrillView } from "@/lib/connectorDrillView";
import { buildConnectorMutationFeedback, buildConnectorMutationKey, type ConnectorMutationFeedback } from "@/lib/connectorMutationView";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { formatOperatorError } from "@/lib/operatorError";

type ConnectorMap<T> = Record<string, T[]>;

const statusLabel = (status: string) => {
  switch (status) {
    case "connected":
    case "configured":
      return "Verbonden";
    case "missing_config":
      return "Configuratie mist";
    case "error":
      return "Fout";
    case "none":
      return "Geen connector";
    default:
      return "Niet verbonden";
  }
};

const getIcon = (type: string) => {
  switch (type.toLowerCase()) {
    case "infrastructure":
      return <Shield className="h-6 w-6" />;
    case "server":
      return <Server className="h-6 w-6" />;
    case "media":
    case "app":
      return <Box className="h-6 w-6" />;
    case "monitoring":
      return <Activity className="h-6 w-6" />;
    case "auth":
      return <Lock className="h-6 w-6" />;
    default:
      return <Unplug className="h-6 w-6" />;
  }
};

const getStatusIcon = (status: string) => {
  if (status === "connected" || status === "configured") {
    return <CheckCircle2 className="h-5 w-5 text-emerald-500" />;
  }
  if (status === "missing_config") {
    return <XCircle className="h-5 w-5 text-rose-500" />;
  }
  return <RefreshCw className="h-5 w-5 text-slate-500" />;
};

const CONNECTOR_CONTEXT_BATCH_SIZE = 3;

const Connectors = () => {
  const [connectors, setConnectors] = useState<Connector[]>([]);
  const [candidatesByConnector, setCandidatesByConnector] = useState<ConnectorMap<ConnectorCandidate>>({});
  const [bindingsByConnector, setBindingsByConnector] = useState<ConnectorMap<ConnectorBinding>>({});
  const [loading, setLoading] = useState(true);
  const [contextLoading, setContextLoading] = useState(false);
  const [testing, setTesting] = useState<string | null>(null);
  const [mutating, setMutating] = useState<string | null>(null);
  const [setupStatus, setSetupStatus] = useState<SetupStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [mutationFeedback, setMutationFeedback] = useState<ConnectorMutationFeedback | null>(null);

  const loadConnectorContext = useCallback(async (items: Connector[]) => {
    const entries: Array<readonly [string, ConnectorCandidate[], ConnectorBinding[]]> = [];
    const loadConnector = async (connector: Connector) => {
      const [candidatesResult, bindingsResult] = await Promise.allSettled([
        appopsClient.getConnectorCandidates(connector.id),
        appopsClient.getConnectorBindings(connector.id),
      ]);
      const candidates = candidatesResult.status === "fulfilled" ? candidatesResult.value : [];
      const bindings = bindingsResult.status === "fulfilled" ? bindingsResult.value : [];
      return [connector.id, candidates, bindings] as const;
    };

    for (let index = 0; index < items.length; index += CONNECTOR_CONTEXT_BATCH_SIZE) {
      const batch = items.slice(index, index + CONNECTOR_CONTEXT_BATCH_SIZE);
      entries.push(...await Promise.all(batch.map(loadConnector)));
    }

    setCandidatesByConnector(Object.fromEntries(entries.map(([id, candidates]) => [id, candidates])));
    setBindingsByConnector(Object.fromEntries(entries.map(([id, , bindings]) => [id, bindings])));
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [data, setup] = await Promise.all([
        appopsClient.getConnectors(),
        appopsClient.getSetupStatus(),
      ]);
      setConnectors(data);
      setSetupStatus(setup);
      setLoading(false);
      setContextLoading(true);
      try {
        await loadConnectorContext(data);
      } finally {
        setContextLoading(false);
      }
    } catch (err) {
      const message = formatOperatorError(err, "Connectors laden mislukt.");
      setError(message);
      setConnectors([]);
      setCandidatesByConnector({});
      setBindingsByConnector({});
      setLoading(false);
    } finally {
      setContextLoading(false);
    }
  }, [loadConnectorContext]);

  useEffect(() => {
    void load();
  }, [load]);

  const connectorSummary = useMemo(() => {
    const totalCandidates = Object.values(candidatesByConnector).reduce((sum, items) => sum + items.length, 0);
    const totalBindings = Object.values(bindingsByConnector).reduce((sum, items) => sum + items.length, 0);
    return { totalCandidates, totalBindings };
  }, [bindingsByConnector, candidatesByConnector]);

  const handleTest = async (id: string) => {
    setTesting(id);
    try {
      const result = await appopsClient.testConnector(id);
      const failed = !result.success || result.result === "failed" || result.decision === "failed" || result.status === "missing_config" || result.decision === "blocked";
      if (failed) {
        showError(`${result.message}${result.missing_config ? " (missing_config)" : ""}`);
      } else {
        showSuccess(result.message);
      }
      await load();
    } finally {
      setTesting(null);
    }
  };

  const handleBind = async (connectorId: string, candidate: ConnectorCandidate) => {
    setMutationFeedback(null);
    setMutating(buildConnectorMutationKey("bind", connectorId, candidate.discoveredContainerId));
    try {
      const result = await appopsClient.bindConnector(connectorId, candidate.discoveredContainerId);
      const feedback = buildConnectorMutationFeedback({
        operation: "bind",
        connectorId,
        subjectName: candidate.displayName,
        success: result.success,
        message: result.message,
      });
      setMutationFeedback(feedback);
      if (!result.success) {
        showError(result.message);
      } else {
        showSuccess(`${candidate.displayName} gekoppeld aan ${connectorId}.`);
      }
      await load();
    } finally {
      setMutating(null);
    }
  };

  const handleUnbind = async (connectorId: string, binding: ConnectorBinding) => {
    setMutationFeedback(null);
    setMutating(buildConnectorMutationKey("unbind", connectorId, binding.appId));
    try {
      const result = await appopsClient.unbindConnector(connectorId, binding.appId);
      const feedback = buildConnectorMutationFeedback({
        operation: "unbind",
        connectorId,
        subjectName: binding.appName,
        success: result.success,
        message: result.message,
      });
      setMutationFeedback(feedback);
      if (!result.success) {
        showError(result.message);
      } else {
        showSuccess(`${binding.appName} ontkoppeld van ${connectorId}.`);
      }
      await load();
    } finally {
      setMutating(null);
    }
  };

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("connectors")} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Integration registry</p>
          <h2>Connectors</h2>
          <p className="mt-1 text-sm text-slate-400">Koppel ontdekte apps aan veilige, auditable connectorflows.</p>
        </div>
        <div className="flex flex-wrap gap-2 text-xs text-slate-400">
          {contextLoading && (
            <span className="metric-capsule text-blue-200">
              <Loader2 className="mr-2 inline h-3 w-3 animate-spin" /> Details laden
            </span>
          )}
          <span className="metric-capsule text-slate-300">{connectorSummary.totalCandidates} discovery matches</span>
          <span className="metric-capsule text-slate-300">{connectorSummary.totalBindings} app bindings</span>
        </div>
      </div>

      {error && (
        <Card className="border-rose-500/20 bg-rose-500/5">
          <CardContent className="flex flex-col gap-3 p-4 text-sm text-rose-300 sm:flex-row sm:items-center sm:justify-between">
            <span>{error}</span>
            <Button onClick={load} variant="outline" size="sm" className="border-rose-500/30 bg-slate-950 text-rose-100">
              <RefreshCw className="mr-2 h-3 w-3" /> Opnieuw proberen
            </Button>
          </CardContent>
        </Card>
      )}

      {setupStatus && setupStatus.summary.connectorsMissingConfig > 0 && (
        <Card className="border-amber-500/20 bg-amber-500/5">
          <CardContent className="p-4 text-sm text-amber-300">
            {setupStatus.summary.connectorsMissingConfig} connectorconfiguratie(s) missen nog velden. Los ze op in de First Run Setup.
            <Link to="/setup" className="ml-2 font-bold text-amber-100 underline">Open Setup</Link>
          </CardContent>
        </Card>
      )}

      {mutationFeedback && (
        <Card className={cn(
          mutationFeedback.tone === "success" ? "border-emerald-500/20 bg-emerald-500/5" : "border-rose-500/20 bg-rose-500/5"
        )}>
          <CardContent className={cn(
            "flex items-start gap-3 p-4 text-sm",
            mutationFeedback.tone === "success" ? "text-emerald-100" : "text-rose-100"
          )}>
            {mutationFeedback.tone === "success" ? <CheckCircle2 className="mt-0.5 h-5 w-5 text-emerald-300" /> : <AlertCircle className="mt-0.5 h-5 w-5 text-rose-300" />}
            <div>
              <p className="font-bold">{mutationFeedback.title}</p>
              <p className={cn("mt-1 text-xs", mutationFeedback.tone === "success" ? "text-emerald-100/80" : "text-rose-100/80")}>{mutationFeedback.description}</p>
            </div>
          </CardContent>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2 2xl:grid-cols-3">
        {!error && connectors.length === 0 && (
          <Card className="border-slate-800 bg-slate-900/50 xl:col-span-2 2xl:col-span-3">
            <CardContent className="p-6 text-sm text-slate-400">
              Geen connectors gevonden.
            </CardContent>
          </Card>
        )}
        {connectors.map(conn => {
          const candidates = candidatesByConnector[conn.id] || [];
          const bindings = bindingsByConnector[conn.id] || [];
          const drill = buildConnectorDrillView(conn, candidates, bindings);
          const boundAppIds = new Set(bindings.map(binding => binding.appId));
          const missingSecrets = drill.missingConfig;

          return (
            <Card
              key={conn.id}
              className={cn(
                "border-slate-800 bg-slate-900/50 transition-colors",
                drill.severity === "critical" && "border-rose-500/30 bg-rose-500/5",
                drill.severity === "warning" && "border-amber-500/20 bg-amber-500/5",
                drill.severity === "healthy" && "border-emerald-500/10"
              )}
            >
              <CardContent className="p-5">
                <div className="flex items-start justify-between gap-4">
                  <div className="flex gap-3">
                    <div
                      className={cn(
                        "flex h-10 w-10 items-center justify-center rounded",
                        conn.status === "connected" ? "bg-emerald-500/10 text-emerald-500" :
                          conn.status === "missing_config" ? "bg-rose-500/10 text-rose-500" : "bg-slate-500/10 text-slate-500"
                      )}
                    >
                      {getIcon(conn.type)}
                    </div>
                    <div>
                      <h3 className="font-bold text-slate-100">{conn.name}</h3>
                      <p className="text-[10px] font-bold uppercase tracking-widest text-slate-500">{conn.type} · {drill.healthLabel}</p>
                    </div>
                  </div>
                  {getStatusIcon(conn.status)}
                </div>

                <div className="mt-5 border-y border-slate-800 py-4">
                  <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
                    <div>
                      <p className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Drill summary</p>
                      <p className="mt-1 text-sm text-slate-300">{drill.operatorHint}</p>
                    </div>
                    <Button asChild variant="outline" size="sm" className="border-slate-800 bg-slate-900 text-slate-300">
                      <Link to={drill.configHref}>
                        <Settings className="mr-2 h-3 w-3" /> {drill.primaryActionLabel}
                      </Link>
                    </Button>
                  </div>
                  <div className="mt-4 grid grid-cols-2 gap-2 lg:grid-cols-4">
                    <div className="border-r border-slate-800 pr-3">
                      <p className="text-[9px] font-bold uppercase tracking-widest text-slate-500">Bindings</p>
                      <p className="text-lg font-black text-white">{drill.counts.bindings}</p>
                    </div>
                    <div className="border-r border-slate-800 px-3">
                      <p className="text-[9px] font-bold uppercase tracking-widest text-slate-500">Open</p>
                      <p className="text-lg font-black text-white">{drill.counts.openCandidates}</p>
                    </div>
                    <div className="border-r border-slate-800 px-3">
                      <p className="text-[9px] font-bold uppercase tracking-widest text-slate-500">Matches</p>
                      <p className="text-lg font-black text-white">{drill.counts.candidates}</p>
                    </div>
                    <div className="pl-3">
                      <p className="text-[9px] font-bold uppercase tracking-widest text-slate-500">Caps</p>
                      <p className="text-lg font-black text-white">{drill.counts.capabilities}</p>
                    </div>
                  </div>
                </div>

                {missingSecrets.length > 0 && (
                  <div className="mt-5 rounded-lg border border-rose-500/20 bg-rose-500/10 p-3 text-rose-400">
                    <div className="flex items-center gap-2">
                      <AlertCircle className="h-4 w-4" />
                      <span className="text-[10px] font-bold uppercase tracking-widest">Missing config</span>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {missingSecrets.map(secret => (
                        <span key={secret} className="rounded bg-rose-950/50 px-2 py-1 font-mono text-[10px]">{secret}</span>
                      ))}
                    </div>
                  </div>
                )}

                <div className="mt-5 space-y-2">
                  <p className="text-[9px] font-bold uppercase tracking-widest text-slate-500">Capabilities</p>
                  <div className="flex flex-wrap gap-1.5">
                    {conn.capabilities.slice(0, 5).map(cap => (
                      <span key={cap} className="rounded border border-slate-800 bg-slate-950 px-1.5 py-0.5 text-[9px] text-slate-400">
                        {cap}
                      </span>
                    ))}
                    {conn.capabilities.length > 5 && (
                      <span className="rounded border border-slate-800 bg-slate-950 px-1.5 py-0.5 text-[9px] text-slate-500">
                        +{conn.capabilities.length - 5}
                      </span>
                    )}
                  </div>
                </div>

                <div className="mt-6 grid gap-4 lg:grid-cols-2">
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <p className="text-[9px] font-bold uppercase tracking-widest text-slate-500">Discovery candidates</p>
                      <span className="text-[10px] text-slate-500">{candidates.length}</span>
                    </div>
                    <div className="space-y-2">
                      {candidates.length === 0 ? (
                        <div className="rounded border border-slate-800 bg-slate-950 p-3 text-xs text-slate-500">Geen passende containers gevonden.</div>
                      ) : candidates.map(candidate => {
                        const isBound = boundAppIds.has(candidate.suggestedAppId) || candidate.lifecycleState === "managed";
                        const busy = mutating === buildConnectorMutationKey("bind", conn.id, candidate.discoveredContainerId);
                        return (
                          <div key={candidate.discoveredContainerId} className="rounded border border-slate-800 bg-slate-950 p-3">
                            <div className="flex items-start justify-between gap-3">
                              <div className="min-w-0">
                                <p className="truncate text-sm font-semibold text-slate-200">{candidate.displayName}</p>
                                <p className="truncate text-[11px] text-slate-500">{candidate.containerName} · {candidate.lifecycleState}</p>
                              </div>
                              <Button
                                onClick={() => handleBind(conn.id, candidate)}
                                disabled={isBound || busy}
                                size="sm"
                                className="h-8 bg-blue-600 text-white hover:bg-blue-500"
                              >
                                {busy ? <Loader2 className="mr-1 h-3 w-3 animate-spin" /> : <Link2 className="mr-1 h-3 w-3" />}
                                {isBound ? "Gebonden" : "Bind"}
                              </Button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <p className="text-[9px] font-bold uppercase tracking-widest text-slate-500">Configured apps</p>
                      <span className="text-[10px] text-slate-500">{bindings.length}</span>
                    </div>
                    <div className="space-y-2">
                      {bindings.length === 0 ? (
                        <div className="rounded border border-slate-800 bg-slate-950 p-3 text-xs text-slate-500">Nog geen apps gekoppeld.</div>
                      ) : bindings.map(binding => {
                        const busy = mutating === buildConnectorMutationKey("unbind", conn.id, binding.appId);
                        return (
                          <div key={`${binding.mappingId}-${binding.appId}`} className="rounded border border-slate-800 bg-slate-950 p-3">
                            <div className="flex items-start justify-between gap-3">
                              <div className="min-w-0">
                                <p className="truncate text-sm font-semibold text-slate-200">{binding.appName}</p>
                                <p className="truncate text-[11px] text-slate-500">{binding.containerName} · {statusLabel(binding.connectorStatus)}</p>
                              </div>
                              <Button
                                onClick={() => handleUnbind(conn.id, binding)}
                                disabled={busy}
                                variant="outline"
                                size="sm"
                                className="h-8 border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800 hover:text-white"
                              >
                                {busy ? <Loader2 className="mr-1 h-3 w-3 animate-spin" /> : <Unlink2 className="mr-1 h-3 w-3" />}
                                Unbind
                              </Button>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </div>

                <div className="mt-6 flex gap-2 border-t border-slate-800 pt-4">
                  <Button
                    onClick={() => handleTest(conn.id)}
                    disabled={testing === conn.id || conn.status === "missing_config"}
                    variant="outline"
                    size="sm"
                    className="flex-1 border-slate-800 bg-slate-900 text-slate-300"
                  >
                    {testing === conn.id ? <RefreshCw className="mr-2 h-3 w-3 animate-spin" /> : <RefreshCw className="mr-2 h-3 w-3" />}
                    Test
                  </Button>
                  <Button asChild variant="outline" size="sm" className="flex-1 border-slate-800 bg-slate-900 text-slate-300">
                    <Link to={buildConnectorConfigLink(conn.id)}>
                      <Settings className="mr-2 h-3 w-3" /> Configureren
                    </Link>
                  </Button>
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>
    </div>
  );
};

export default Connectors;
