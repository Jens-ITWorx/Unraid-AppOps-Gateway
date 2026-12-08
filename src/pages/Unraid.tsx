import { useEffect, useState } from "react";
import { Activity, AlertTriangle, Clock, Cpu, Database, HardDrive, Info, Layers, Share2, Terminal } from "lucide-react";

import { appopsClient } from "@/api/appopsClient";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { StatusChip } from "@/components/StatusChip";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { cn } from "@/lib/utils";
import type { UnraidDisksResponse, UnraidDockerResponse, UnraidSharesResponse, UnraidSummary } from "@/types/appops";

const usagePercent = (usedGiB: number, sizeGiB: number) => {
  if (!sizeGiB || sizeGiB <= 0) return 0;
  return Math.min(100, Math.round((usedGiB / sizeGiB) * 100));
};

const Unraid = () => {
  const [unraid, setUnraid] = useState<UnraidSummary | null>(null);
  const [disks, setDisks] = useState<UnraidDisksResponse | null>(null);
  const [shares, setShares] = useState<UnraidSharesResponse | null>(null);
  const [docker, setDocker] = useState<UnraidDockerResponse | null>(null);
  const [partialErrors, setPartialErrors] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let mounted = true;

    Promise.allSettled([
      appopsClient.getUnraidSummary(),
      appopsClient.getUnraidDisks(),
      appopsClient.getUnraidShares(),
      appopsClient.getUnraidDocker(),
    ]).then(results => {
      if (!mounted) return;

      const errors: string[] = [];
      const [summaryResult, disksResult, sharesResult, dockerResult] = results;

      if (summaryResult.status === "fulfilled") setUnraid(summaryResult.value);
      else errors.push("Summary kon niet worden geladen.");

      if (disksResult.status === "fulfilled") {
        setDisks(disksResult.value);
        if (disksResult.value.status && disksResult.value.status !== "ok") errors.push(`Disks: ${disksResult.value.reason || disksResult.value.status}`);
      } else {
        errors.push("Disks konden niet worden geladen.");
      }

      if (sharesResult.status === "fulfilled") {
        setShares(sharesResult.value);
        if (sharesResult.value.status && sharesResult.value.status !== "ok") errors.push(`Shares: ${sharesResult.value.reason || sharesResult.value.status}`);
      } else {
        errors.push("Shares konden niet worden geladen.");
      }

      if (dockerResult.status === "fulfilled") {
        setDocker(dockerResult.value);
        if (dockerResult.value.reason) errors.push(`Docker: ${dockerResult.value.reason}`);
      } else {
        errors.push("Docker status kon niet worden geladen.");
      }

      setPartialErrors(errors);
      setLoading(false);
    });

    return () => {
      mounted = false;
    };
  }, []);

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("unraid")} />
      </div>
    );
  }

  const diskList = disks?.disks || [];
  const shareList = shares?.shares || [];
  const arrayStatus = unraid?.arrayStatus || "unknown";
  const cacheUsage = unraid?.cacheUsage;
  const cpuUsage = unraid?.cpuUsage;
  const ramUsage = unraid?.ramUsage;
  const diskWarnings = disks?.diskWarnings ?? unraid?.diskWarnings;

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Host telemetry ledger</p>
          <h2>Unraid Server</h2>
          <p className="mt-1 text-sm text-slate-400">Hardware-, array-, disk- en sharestatus van de hostmachine.</p>
        </div>
        <div className={cn("metric-capsule", unraid?.uptime ? "text-emerald-300" : "text-amber-300")}>
          <Clock className="h-4 w-4" />
          <span>Uptime: {unraid?.uptime || "unknown"}</span>
        </div>
      </div>

      {partialErrors.length > 0 && (
        <Card className="border-amber-500/20 bg-amber-500/5">
          <CardContent className="flex items-start gap-3 p-4">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" />
            <div>
              <p className="text-sm font-bold text-amber-100">Unraid data deels geladen</p>
              <ul className="mt-2 space-y-1 text-xs text-amber-100/75">
                {partialErrors.slice(0, 5).map(error => <li key={error}>{error}</li>)}
              </ul>
            </div>
          </CardContent>
        </Card>
      )}

      <Tabs defaultValue="overview" className="space-y-6">
        <div className="overflow-x-auto pb-2 scrollbar-hide">
          <TabsList className="inline-flex w-auto border-slate-800 bg-slate-900">
            <TabsTrigger value="overview">Overzicht</TabsTrigger>
            <TabsTrigger value="array">Array</TabsTrigger>
            <TabsTrigger value="disks">Disks</TabsTrigger>
            <TabsTrigger value="shares">Shares</TabsTrigger>
            <TabsTrigger value="docker">Docker</TabsTrigger>
          </TabsList>
        </div>

        <TabsContent value="overview" className="space-y-6">
          <div className="grid grid-cols-1 gap-6 md:grid-cols-3">
            <Card className="border-slate-800 bg-slate-900/50">
              <CardHeader className="pb-2">
                <CardTitle className="flex items-center gap-2 text-xs font-bold uppercase tracking-widest text-slate-500">
                  <Database className="h-4 w-4 text-blue-500" /> Array Status
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="mb-4 flex items-center justify-between">
                  <h3 className="text-2xl font-bold capitalize text-white">{arrayStatus}</h3>
                  <StatusChip status={arrayStatus === "started" ? "healthy" : "warning"} />
                </div>
                <div className="space-y-2 text-xs">
                  <div className="flex justify-between"><span className="text-slate-400">Parity</span><span className="font-bold text-emerald-500">{unraid?.parityStatus || "unknown"}</span></div>
                  <div className="flex justify-between"><span className="text-slate-400">Warnings</span><span className="font-bold text-rose-500">{diskWarnings ?? "n/a"}</span></div>
                </div>
              </CardContent>
            </Card>

            <Card className="border-slate-800 bg-slate-900/50">
              <CardHeader className="pb-2">
                <CardTitle className="flex items-center gap-2 text-xs font-bold uppercase tracking-widest text-slate-500">
                  <Activity className="h-4 w-4 text-amber-500" /> Cache Usage
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="mb-4 flex items-center justify-between">
                  <h3 className="text-2xl font-bold text-white">{cacheUsage === undefined ? "n/a" : `${cacheUsage}%`}</h3>
                  <span className={cn("text-[10px] font-bold uppercase", cacheUsage === undefined ? "text-slate-500" : cacheUsage >= 85 ? "text-amber-500" : "text-emerald-500")}>{cacheUsage === undefined ? "Onbekend" : cacheUsage >= 85 ? "Bijna vol" : "Normaal"}</span>
                </div>
                <Progress value={cacheUsage ?? 0} className="h-2 bg-slate-800" />
              </CardContent>
            </Card>

            <Card className="border-slate-800 bg-slate-900/50">
              <CardHeader className="pb-2">
                <CardTitle className="flex items-center gap-2 text-xs font-bold uppercase tracking-widest text-slate-500">
                  <Cpu className="h-4 w-4 text-indigo-500" /> System Load
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <div className="space-y-1">
                    <div className="flex justify-between text-[10px] uppercase"><span className="text-slate-400">CPU</span><span className="text-slate-200">{cpuUsage === undefined ? "n/a" : `${cpuUsage}%`}</span></div>
                    <Progress value={cpuUsage ?? 0} className="h-1 bg-slate-800" />
                  </div>
                  <div className="space-y-1">
                    <div className="flex justify-between text-[10px] uppercase"><span className="text-slate-400">RAM</span><span className="text-slate-200">{ramUsage === undefined ? "n/a" : `${ramUsage}%`}</span></div>
                    <Progress value={ramUsage ?? 0} className="h-1 bg-slate-800" />
                  </div>
                </div>
              </CardContent>
            </Card>
          </div>

          <div className="grid grid-cols-1 gap-8 lg:grid-cols-2">
            <Card className="border-slate-800 bg-slate-900/50">
              <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Disk Overzicht</CardTitle></CardHeader>
              <CardContent className="grid gap-4 md:grid-cols-2 2xl:grid-cols-3">
                {diskList.map(disk => {
                  const usage = usagePercent(disk.usedGiB || 0, disk.sizeGiB || 0);
                  return (
                  <div key={disk.name} className="flex items-center gap-4 rounded-lg border border-slate-800 bg-slate-950 p-3">
                    <HardDrive className="h-5 w-5 text-slate-500" />
                    <div className="min-w-0 flex-1">
                      <div className="mb-1 flex justify-between text-xs">
                        <span className="font-bold text-slate-200">{disk.name}</span>
                        <span className={cn("font-bold", disk.healthy === false ? "text-rose-400" : usage >= 90 ? "text-amber-400" : "text-emerald-400")}>{usage}%</span>
                      </div>
                      <Progress value={usage} className="h-1 bg-slate-900" />
                      <div className="mt-2 flex justify-between gap-3 text-[10px] uppercase text-slate-500">
                        <span>{Math.round(disk.usedGiB || 0)} GiB gebruikt</span>
                        <span>{Math.round(disk.sizeGiB || 0)} GiB totaal</span>
                      </div>
                    </div>
                  </div>
                  );
                })}
                {diskList.length === 0 && <p className="text-xs text-slate-500 md:col-span-2 2xl:col-span-3">Geen diskdetails beschikbaar via de huidige Unraid API schemarespons.</p>}
              </CardContent>
            </Card>

            <Card className="border-slate-800 bg-slate-900/50">
              <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Read-Only Gateway</CardTitle></CardHeader>
              <CardContent className="space-y-4 text-xs text-slate-400">
                <div className="rounded-lg border border-blue-500/20 bg-blue-600/5 p-4">
                  <h4 className="mb-2 flex items-center gap-2 text-sm font-bold text-blue-400"><Info className="h-4 w-4" /> Geen host-mutaties</h4>
                  <p className="leading-relaxed">AppOps leest Unraid status, disks, shares en dockerstatus uit. Array stop/start, disk-format, prune en storage-move blijven buiten V1.</p>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div className="rounded border border-slate-800 bg-slate-950 p-3"><p className="text-[10px] uppercase text-slate-500">Disks</p><p className="text-xl font-bold text-white">{disks ? diskList.length : "n/a"}</p></div>
                  <div className="rounded border border-slate-800 bg-slate-950 p-3"><p className="text-[10px] uppercase text-slate-500">Shares</p><p className="text-xl font-bold text-white">{shares ? shareList.length : "n/a"}</p></div>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="array">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Array Configuratie</CardTitle></CardHeader>
            <CardContent className="grid gap-4 md:grid-cols-3">
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-4"><p className="text-[10px] font-bold uppercase text-slate-500">Array</p><p className="mt-2 text-lg font-bold capitalize text-white">{arrayStatus}</p></div>
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-4"><p className="text-[10px] font-bold uppercase text-slate-500">Parity</p><p className="mt-2 text-lg font-bold text-white">{unraid?.parityStatus || "unknown"}</p></div>
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-4"><p className="text-[10px] font-bold uppercase text-slate-500">Warnings</p><p className="mt-2 text-lg font-bold text-white">{diskWarnings ?? "n/a"}</p></div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="disks">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Live Disk Details</CardTitle></CardHeader>
            <CardContent className="space-y-3">
              {diskList.map(disk => {
                const usage = usagePercent(disk.usedGiB || 0, disk.sizeGiB || 0);
                return (
                <div key={disk.name} className="grid gap-3 rounded-lg border border-slate-800 bg-slate-950 p-4 lg:grid-cols-[minmax(12rem,1fr)_minmax(16rem,2fr)_auto] lg:items-center">
                  <div className="flex items-center gap-3">
                    <HardDrive className="h-5 w-5 text-blue-400" />
                    <div>
                      <p className="text-sm font-bold text-white">{disk.name}</p>
                      <p className="text-[10px] uppercase text-slate-500">{Math.round(disk.usedGiB || 0)} / {Math.round(disk.sizeGiB || 0)} GiB gebruikt</p>
                    </div>
                  </div>
                  <div className="min-w-0">
                    <div className="mb-1 flex justify-between text-[10px] uppercase text-slate-500"><span>Bezetting</span><span>{usage}%</span></div>
                    <Progress value={usage} className="h-1.5 bg-slate-900" />
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusChip status={disk.healthy === false || usage >= 95 ? "warning" : "healthy"} />
                    <span className="text-xs text-slate-400">{disk.status}</span>
                  </div>
                </div>
                );
              })}
              {diskList.length === 0 && <div className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-4 text-sm text-amber-100">Geen diskdetails beschikbaar. AppOps toont geen verzonnen disks wanneer het Unraid GraphQL schema de gevraagde velden niet levert.</div>}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="shares">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader><CardTitle className="flex items-center gap-2 text-sm font-bold uppercase tracking-wider text-slate-400"><Share2 className="h-4 w-4" /> Live Shares</CardTitle></CardHeader>
            <CardContent className="grid gap-4 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
              {shareList.map(share => {
                const usage = usagePercent(share.usedGiB, share.sizeGiB);
                return (
                  <div key={share.name} className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                    <div className="mb-3 flex items-center justify-between gap-3">
                      <p className="truncate text-sm font-bold text-white">{share.name}</p>
                      <StatusChip status={share.critical || usage >= 90 ? "warning" : "healthy"} />
                    </div>
                    <Progress value={usage} className="h-1.5 bg-slate-900" />
                    <p className="mt-2 text-[10px] uppercase text-slate-500">{usage}% gebruikt</p>
                  </div>
                );
              })}
              {shareList.length === 0 && <div className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-4 text-sm text-amber-100 md:col-span-2 xl:col-span-3 2xl:col-span-4">Geen sharedetails beschikbaar via de huidige Unraid API schemarespons. Storage toont wel Portainer container volume hints wanneer beschikbaar.</div>}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="docker">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Docker Service Status</CardTitle></CardHeader>
            <CardContent className="space-y-6">
              <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950 p-4">
                <div className="flex items-center gap-4">
                  <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-blue-500/10 text-blue-500">
                    <Layers className="h-6 w-6" />
                  </div>
                  <div>
                    <p className="text-sm font-bold text-white">Docker Engine</p>
                    <p className="text-[10px] uppercase text-slate-500">{docker?.status || "unknown"}</p>
                  </div>
                </div>
                <StatusChip status={docker?.running ? "running" : "warning"} />
              </div>
              {docker?.reason && <p className="text-xs text-amber-300">{docker.reason}</p>}
              <p className="text-xs text-slate-500">Container-, image- en volume-aantallen komen in V1 uit Portainer/Inventory; deze Unraid-tab toont alleen de read-only Docker service status.</p>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900 p-4">
        <div className="flex items-center gap-3">
          <Terminal className="h-5 w-5 text-slate-500" />
          <div>
            <p className="text-xs font-bold text-slate-200">Unraid API Connector</p>
            <p className="text-[10px] uppercase text-slate-500">Endpoint: configured GraphQL base URL</p>
          </div>
        </div>
        <span className="text-[10px] font-bold uppercase text-slate-500">Read-only</span>
      </div>
    </div>
  );
};

export default Unraid;
