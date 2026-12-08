import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { AlertTriangle, CheckCircle2, EyeOff, FileSearch, KeyRound, Lock, RefreshCw, ShieldCheck } from "lucide-react";
import { appopsClient } from "@/api/appopsClient";
import { SecretStatus, SecretsResponse } from "@/types/appops";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { buildSecretEmptyState, buildSecretOwnerLink, filterSecrets } from "@/lib/secretOwnerLink";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { cn } from "@/lib/utils";

const emptySecrets: SecretsResponse = {
  storage: {
    encryptedAtRest: false,
    enabled: false,
    keySource: "missing",
    rotationEnabled: false,
    productionReady: false,
    status: "warning",
    warnings: [],
  },
  secrets: [],
};

const formatTime = (value?: string | null) => {
  if (!value) return "niet beschikbaar";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
};

const statusLabel = (secret: SecretStatus) => {
  if (secret.status === "env_fallback") return "env fallback";
  return secret.hasSecret ? "configured" : "missing";
};

const Secrets = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const query = (searchParams.get("query") || "").trim();
  const [payload, setPayload] = useState<SecretsResponse>(emptySecrets);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    setPayload(await appopsClient.getSecrets());
    setLoading(false);
  };

  useEffect(() => {
    void load();
  }, []);

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("secrets")} />
      </div>
    );
  }

  const configured = payload.secrets.filter(secret => secret.hasSecret).length;
  const missing = payload.secrets.length - configured;
  const rotationDue = payload.secrets.filter(secret => secret.rotationRecommended).length;
  const storageReady = payload.storage.enabled && payload.storage.encryptedAtRest;
  const visibleSecrets = filterSecrets(payload.secrets, query);
  const emptyState = visibleSecrets.length === 0
    ? buildSecretEmptyState({ totalSecrets: payload.secrets.length, visibleSecrets: visibleSecrets.length, query })
    : null;

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white">Secrets Vault</h2>
          <p className="mt-1 text-slate-400">Write-only connector secrets met encrypted-at-rest status.</p>
        </div>
        <div className="flex w-full flex-col gap-2 sm:flex-row sm:flex-wrap lg:w-auto lg:justify-end">
          <Button asChild variant="outline" className="border-slate-800 bg-slate-900 text-slate-200">
            <Link to="/ai/security-reviewer"><FileSearch className="mr-2 h-4 w-4" /> AI Review</Link>
          </Button>
          <Button asChild variant="outline" className="border-slate-800 bg-slate-900 text-slate-200">
            <Link to="/ai/remediation-planner"><FileSearch className="mr-2 h-4 w-4" /> Planner</Link>
          </Button>
          <Button onClick={load} disabled={loading} variant="outline" className="border-slate-800 bg-slate-900 text-slate-200">
            <RefreshCw className={cn("mr-2 h-4 w-4", loading && "animate-spin")} /> Refresh
          </Button>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <Card className={cn("border-slate-800 bg-slate-900/50", storageReady && "border-emerald-500/20 bg-emerald-500/5")}>
          <CardContent className="p-5">
            <div className="mb-2 flex items-center gap-2 text-emerald-300">
              <Lock className="h-4 w-4" />
              <span className="text-[10px] font-bold uppercase">Encrypted at rest</span>
            </div>
            <p className="text-2xl font-bold text-white">{storageReady ? "enabled" : "warning"}</p>
            <p className="mt-1 text-[10px] uppercase text-slate-500">key source: {payload.storage.keySource}</p>
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardContent className="p-5">
            <div className="mb-2 flex items-center gap-2 text-blue-300">
              <ShieldCheck className="h-4 w-4" />
              <span className="text-[10px] font-bold uppercase">Production ready</span>
            </div>
            <p className="text-2xl font-bold text-white">{payload.storage.productionReady ? "yes" : "no"}</p>
            <p className="mt-1 text-[10px] uppercase text-slate-500">
              {rotationDue > 0 ? `${rotationDue} replacement(s) advised` : `rotation: ${payload.storage.rotationEnabled ? "enabled" : "manual"}`}
            </p>
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardContent className="p-5">
            <div className="mb-2 flex items-center gap-2 text-cyan-300">
              <KeyRound className="h-4 w-4" />
              <span className="text-[10px] font-bold uppercase">Configured</span>
            </div>
            <p className="text-2xl font-bold text-white">{configured}</p>
            <p className="mt-1 text-[10px] uppercase text-slate-500">secret refs</p>
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardContent className="p-5">
            <div className="mb-2 flex items-center gap-2 text-amber-300">
              <AlertTriangle className="h-4 w-4" />
              <span className="text-[10px] font-bold uppercase">Missing</span>
            </div>
            <p className="text-2xl font-bold text-white">{missing}</p>
            <p className="mt-1 text-[10px] uppercase text-slate-500">needs connector setup</p>
          </CardContent>
        </Card>
      </div>

      {payload.storage.warnings.length > 0 && (
        <div className="rounded border border-amber-500/20 bg-amber-500/10 p-4 text-sm text-amber-200">
          {payload.storage.warnings.join(" ")}
        </div>
      )}

      {query && (
        <div className="flex flex-col gap-3 rounded-lg border border-blue-500/20 bg-blue-500/5 p-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <p className="text-sm font-bold text-blue-100">Gefilterd op secret context</p>
            <p className="mt-1 text-xs text-blue-200/70">{visibleSecrets.length} secret reference(s) gevonden voor `{query}`.</p>
          </div>
          <Button type="button" variant="outline" size="sm" onClick={() => setSearchParams({})} className="border-blue-500/20 bg-slate-950 text-blue-200 hover:bg-blue-500/10">
            Toon alles
          </Button>
        </div>
      )}

      <Card className="border-slate-800 bg-slate-900/50">
        <CardHeader className="flex flex-row items-center justify-between">
          <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Secret references</CardTitle>
          <Link to="/setup">
            <Button size="sm" className="bg-blue-600 text-white hover:bg-blue-500">Set or replace secret</Button>
          </Link>
        </CardHeader>
        <CardContent className="overflow-x-auto p-0">
          <Table>
            <TableHeader className="bg-slate-950">
              <TableRow className="border-slate-800 hover:bg-transparent">
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Ref</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Used by</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Value</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Last updated</TableHead>
                <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Last used</TableHead>
                <TableHead className="text-right text-[10px] font-bold uppercase tracking-widest text-slate-500">Status</TableHead>
                <TableHead className="text-right text-[10px] font-bold uppercase tracking-widest text-slate-500">Configure</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {visibleSecrets.map(secret => (
                <TableRow key={secret.secretRef} className="border-slate-800 hover:bg-slate-900/50">
                  <TableCell className="font-mono text-xs text-slate-200">{secret.secretRef}</TableCell>
                  <TableCell className="text-xs text-slate-400">{secret.usedBy.length ? secret.usedBy.join(", ") : "unassigned"}</TableCell>
                  <TableCell>
                    <div className="flex items-center gap-2 text-xs text-slate-500">
                      <EyeOff className="h-3 w-3" />
                      <span>write-only</span>
                    </div>
                  </TableCell>
                  <TableCell className="text-xs text-slate-500">{formatTime(secret.lastUpdated)}</TableCell>
                  <TableCell className="text-xs text-slate-500">{formatTime(secret.lastUsed)}</TableCell>
                  <TableCell className="text-right">
                    <div className="flex flex-col items-end gap-1">
                      <span className={cn(
                        "inline-flex items-center gap-1 rounded border px-2 py-1 text-[10px] font-bold uppercase",
                        secret.hasSecret
                          ? "border-emerald-500/20 bg-emerald-500/10 text-emerald-300"
                          : "border-amber-500/20 bg-amber-500/10 text-amber-300"
                      )}>
                        {secret.hasSecret && <CheckCircle2 className="h-3 w-3" />}
                        {statusLabel(secret)}
                      </span>
                      {secret.rotationRecommended && (
                        <span className="text-[10px] font-bold uppercase text-amber-300">
                          replace advised · {secret.ageDays ?? 90}+ days
                        </span>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="text-right">
                    <Button asChild size="sm" variant="outline" className="border-slate-800 bg-slate-950 text-xs text-slate-200">
                      <Link to={buildSecretOwnerLink(secret)}>Open</Link>
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
              {emptyState && (
                <TableRow className="border-slate-800">
                  <TableCell colSpan={7} className="px-6 py-16">
                    <div className="mx-auto flex max-w-2xl flex-col items-center text-center">
                      <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-slate-800 bg-slate-950 text-amber-400">
                        <KeyRound className="h-5 w-5" />
                      </div>
                      <p className="text-base font-bold text-slate-100">{emptyState.title}</p>
                      <p className="mt-2 text-sm leading-6 text-slate-400">{emptyState.message}</p>
                      <div className="mt-5 flex flex-wrap justify-center gap-2">
                        {emptyState.actions.map(action => (
                          <Button key={action.href} asChild variant="outline" size="sm" className="border-slate-800 bg-slate-950 text-slate-200">
                            <Link
                              to={action.href}
                              onClick={() => {
                                if (action.href === "/secrets") setSearchParams({});
                              }}
                            >
                              {action.label}
                            </Link>
                          </Button>
                        ))}
                      </div>
                    </div>
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
};

export default Secrets;
