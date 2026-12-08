import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Bot, Brain, CheckCircle2, Copy, Network, RefreshCw, Search, ShieldCheck, Workflow } from "lucide-react";

import { appopsClient } from "@/api/appopsClient";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { StatusChip } from "@/components/StatusChip";
import type { RagQueryResult } from "@/types/appops";
import { showError, showSuccess } from "@/utils/toast";
import { USER_SESSION_EVENT } from "@/api/userSession";
import { GovernedIntegrationFlow } from "@/components/integrations/GovernedIntegrationFlow";
import { copyTextToClipboard } from "@/lib/clipboard";
import { getIntegrationRuntimeStates } from "@/lib/integrationFlow";


const serviceStatus = (loading: boolean, unavailable: boolean, enabled?: boolean, authenticated?: boolean, state?: string) => {
  if (loading) return "loading" as const;
  if (unavailable) return "warning" as const;
  if (!enabled) return "stopped" as const;
  return authenticated && (state === "listening" || state === "reachable") ? "healthy" as const : "warning" as const;
};

const formatDateTime = (value?: string | null) => {
  if (!value) return "Nog niet geverifieerd";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Ongeldige runtime-tijd" : date.toLocaleString("nl-BE");
};

const confidenceLabel = (value: string) => value === "high" ? "hoog" : value === "medium" ? "gemiddeld" : "geen";

const Integrations = () => {
  const queryClient = useQueryClient();
  const [question, setQuestion] = useState("Welke AppOps-acties vereisen goedkeuring en waarom?");
  const [result, setResult] = useState<RagQueryResult | null>(null);
  const statusQuery = useQuery({
    queryKey: ["integration-status"],
    queryFn: () => appopsClient.getIntegrationStatus(),
    refetchInterval: query => query.state.status === "error" ? false : 30_000,
  });
  const refetchIntegrationStatus = statusQuery.refetch;
  useEffect(() => {
    const refresh = () => void refetchIntegrationStatus();
    document.addEventListener(USER_SESSION_EVENT, refresh);
    return () => document.removeEventListener(USER_SESSION_EVENT, refresh);
  }, [refetchIntegrationStatus]);
  const queryMutation = useMutation({
    mutationFn: (value: string) => appopsClient.queryRag(value),
    onMutate: () => setResult(null),
    onSuccess: setResult,
    onError: () => showError("De RAG-query kon niet worden uitgevoerd."),
  });
  const reindexMutation = useMutation({
    mutationFn: () => appopsClient.rebuildRagIndex(),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["integration-status"] });
      showSuccess("De lokale RAG-index is opnieuw opgebouwd.");
    },
    onError: () => showError("De lokale RAG-index kon niet opnieuw worden opgebouwd."),
  });

  const status = statusQuery.data;
  const runtimeStates = getIntegrationRuntimeStates(status, statusQuery.isPending, statusQuery.isError);
  const ragReadyForQuery = runtimeStates.rag === "healthy";
  const boundaryCritical = runtimeStates.executionBoundary === "critical";
  const boundaryVerified = runtimeStates.executionBoundary === "healthy";
  const boundaryLabel = boundaryCritical
    ? "Onveilige directe executie"
    : boundaryVerified
      ? "Geen directe executie"
      : statusQuery.isPending
        ? "Executiegrens controleren"
        : "Executiegrens niet geverifieerd";
  const origin = typeof window === "undefined" ? "http://appops.local" : window.location.origin;
  const mcpUrl = `${origin}${status?.mcp.endpoint ?? "/mcp"}`;
  const n8nUrl = `${origin}${status?.n8n.endpoint ?? "/api/integrations/n8n"}`;
  const copy = async (value: string, label: string) => {
    try {
      await copyTextToClipboard(value);
      showSuccess(`${label} gekopieerd.`);
    } catch {
      showError(`${label} kon niet worden gekopieerd.`);
    }
  };
  const canQuery = ragReadyForQuery && Boolean(question.trim()) && !queryMutation.isPending;
  const submitQuery = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (canQuery) queryMutation.mutate(question.trim());
  };

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Private intelligence bridge</p>
          <h2 className="flex items-center gap-2"><Network className="h-6 w-6 text-blue-400" /> MCP, RAG & n8n</h2>
          <p className="mt-1 max-w-3xl text-sm text-slate-400">
            Eén begrensde integratielaag voor live context, brongebonden kennis en workflows. Mutaties blijven achter policy, preflight en menselijke approvals.
          </p>
        </div>
        <div
          role={boundaryCritical ? "alert" : "status"}
          aria-live="polite"
          className={`metric-capsule flex items-center gap-2 whitespace-nowrap ${boundaryCritical ? "border-rose-500/40 text-rose-300" : boundaryVerified ? "border-emerald-500/30 text-emerald-300" : "border-amber-500/30 text-amber-300"}`}
        >
          {boundaryCritical ? <AlertTriangle className="h-4 w-4" /> : <ShieldCheck className="h-4 w-4" />} {boundaryLabel}
        </div>
      </div>

      {statusQuery.error && (
        <div role="alert" className="flex flex-col gap-3 rounded border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200 sm:flex-row sm:items-center sm:justify-between">
          <span>Integratiestatus kon niet worden geladen: {statusQuery.error.message}</span>
          <Button variant="outline" size="sm" disabled={statusQuery.isFetching} onClick={() => void statusQuery.refetch()}>
            <RefreshCw className={`mr-2 h-4 w-4 ${statusQuery.isFetching ? "animate-spin" : ""}`} /> Opnieuw controleren
          </Button>
        </div>
      )}

      <GovernedIntegrationFlow status={status} loading={statusQuery.isPending} unavailable={statusQuery.isError} />

      <div className="grid gap-4 xl:grid-cols-3">
        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between gap-3">
              <CardTitle className="flex items-center gap-2 text-base"><Bot className="h-4 w-4 text-blue-400" /> MCP Server</CardTitle>
              <StatusChip status={serviceStatus(statusQuery.isPending, statusQuery.isError, status?.mcp.enabled, status?.mcp.authenticated, status?.mcp.state)} />
            </div>
          </CardHeader>
          <CardContent className="space-y-3 text-sm text-slate-400">
            <p>Stateless Streamable HTTP met read-only AppOps-tools, live policy previews en RAG-retrieval.</p>
            <div className="flex gap-2">
              <code className="min-w-0 flex-1 truncate rounded border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300">{mcpUrl}</code>
              <Button variant="outline" size="icon" aria-label="MCP URL kopiëren" onClick={() => void copy(mcpUrl, "MCP URL")}><Copy className="h-4 w-4" /></Button>
            </div>
            <p className="text-xs">Authenticatie: afzonderlijke Bearer-token. Geen operator- of voice-tokenhergebruik.</p>
            <p className="text-xs text-slate-500">Protocolstatus: {status?.mcp.state ?? "onbekend"} · laatst geverifieerd {formatDateTime(status?.mcp.lastVerifiedAt)}</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between gap-3">
              <CardTitle className="flex items-center gap-2 text-base"><Brain className="h-4 w-4 text-violet-400" /> Lokale RAG</CardTitle>
              <StatusChip status={runtimeStates.rag} />
            </div>
          </CardHeader>
          <CardContent className="space-y-3 text-sm text-slate-400">
            <p className={runtimeStates.rag === "critical" ? "font-semibold text-rose-300" : undefined}>
              {runtimeStates.rag === "critical"
                ? "Kritieke status: de runtime meldt geïndexeerde secrets. RAG-query's blijven geblokkeerd totdat een veilige herindexering en secret scan slagen."
                : statusQuery.isPending
                  ? "Bronnen en chunks worden geladen…"
                  : statusQuery.isError
                    ? "RAG-status is onbekend totdat je opnieuw bent aangemeld."
                    : `${status?.rag.sources ?? 0} bronnen en ${status?.rag.chunks ?? 0} chunks, aangevuld met actuele apps, policies, audit en notificaties.`}
            </p>
            <div className="flex items-center justify-between rounded border border-slate-800 bg-slate-950 px-3 py-2 text-xs">
              <span>Secret scan</span>
              <span className={`font-semibold ${runtimeStates.rag === "critical" ? "text-rose-300" : statusQuery.isError || !status?.rag.secretScanStatus?.startsWith("passed") ? "text-amber-400" : "text-emerald-400"}`}>
                {runtimeStates.rag === "critical" ? "GEBLOKKEERD" : statusQuery.isPending ? "…" : statusQuery.isError ? "ONBEKEND" : status?.rag.secretScanStatus === "passed_with_redactions" ? `${status.rag.redactedMatches ?? 0} REDACTIES` : status?.rag.secretScanStatus === "passed" ? "GESLAAGD" : "ONBEKEND"}
              </span>
            </div>
            <p className="text-xs text-slate-500">Laatst geïndexeerd: {formatDateTime(status?.rag.lastIndexedAt)}</p>
            <Button variant="outline" size="sm" disabled={statusQuery.isError || reindexMutation.isPending} onClick={() => reindexMutation.mutate()}>
              <RefreshCw className={`mr-2 h-4 w-4 ${reindexMutation.isPending ? "animate-spin" : ""}`} /> Index opnieuw opbouwen
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-center justify-between gap-3">
              <CardTitle className="flex items-center gap-2 text-base"><Workflow className="h-4 w-4 text-amber-400" /> n8n Gateway</CardTitle>
              <StatusChip status={serviceStatus(statusQuery.isPending, statusQuery.isError, status?.n8n.enabled, status?.n8n.authenticated, status?.n8n.state)} />
            </div>
          </CardHeader>
          <CardContent className="space-y-3 text-sm text-slate-400">
            <p>Event polling, policy-preflight, approval-aanmaak en statusreads. Er bestaat bewust geen n8n execute-endpoint.</p>
            <div className="flex gap-2">
              <code className="min-w-0 flex-1 truncate rounded border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-300">{n8nUrl}</code>
              <Button variant="outline" size="icon" aria-label="n8n URL kopiëren" onClick={() => void copy(n8nUrl, "n8n URL")}><Copy className="h-4 w-4" /></Button>
            </div>
            <p className={`text-xs ${status?.n8n.canExecute ? "font-semibold text-rose-300" : ""}`}>
              {status?.n8n.canExecute
                ? "Onveilige status: directe n8n-executie is actief. Schakel deze integratie uit en controleer de backend."
                : "Idempotency-Key is verplicht bij approval-aanmaak; beslissen en uitvoeren blijft operatorwerk."}
            </p>
            <p className="text-xs text-slate-500">
              Workflowstatus: {status?.n8n.state ?? "onbekend"} · laatst gezien {formatDateTime(status?.n8n.lastVerifiedAt)}
              {status?.n8n.workflow?.backlogRemaining ? " · backlog wordt begrensd verwerkt" : ""}
            </p>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base"><Search className="h-4 w-4 text-blue-400" /> RAG-query testen</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <form className="flex flex-col gap-2 sm:flex-row" onSubmit={submitQuery} aria-busy={queryMutation.isPending}>
            <Input
              aria-label="Vraag aan lokale RAG"
              value={question}
              onChange={(event) => setQuestion(event.target.value)}
              placeholder="Vraag naar apps, policies, audit of documentatie"
            />
            <Button type="submit" disabled={!canQuery}>
              <Search className="mr-2 h-4 w-4" /> Zoeken
            </Button>
          </form>
          {!statusQuery.isPending && !statusQuery.isError && !ragReadyForQuery && (
            <p role="alert" className="text-sm text-amber-300">RAG-query's zijn fail-closed totdat de indexstatus en secret scan veilig zijn.</p>
          )}
          {queryMutation.error && <p className="text-sm text-rose-300">{queryMutation.error.message}</p>}
          {ragReadyForQuery && result && (
            <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_420px]">
              <div className="rounded border border-slate-800 bg-slate-950/60 p-4">
                <div className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-emerald-400">
                  <CheckCircle2 className="h-4 w-4" /> Zekerheid {confidenceLabel(result.confidence)}
                </div>
                <p className="mb-3 border-b border-slate-800 pb-3 font-mono text-xs text-blue-300">{result.question}</p>
                <p className="whitespace-pre-line text-sm leading-6 text-slate-300">{result.answer}</p>
              </div>
              <div className="space-y-2">
                {result.citations.map((citation) => (
                  <div key={citation.id} className="rounded border border-slate-800 bg-slate-900 p-3">
                    <p className="text-xs font-semibold text-slate-200">[{citation.rank}] {citation.title}</p>
                    <p className="mt-1 truncate font-mono text-[10px] text-blue-400">{citation.uri}</p>
                    <p className="mt-2 line-clamp-2 text-xs leading-5 text-slate-500">{citation.excerpt}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};

export default Integrations;
