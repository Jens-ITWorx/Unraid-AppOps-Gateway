import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, Database, EyeOff, Folder, HardDrive, RefreshCw, Server, ShieldAlert } from "lucide-react";
import { appopsClient } from "@/api/appopsClient";
import { StorageSummary } from "@/types/appops";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { StatusChip } from "@/components/StatusChip";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { formatOperatorError } from "@/lib/operatorError";

const usagePercent = (usedGiB: number, sizeGiB: number) => {
  if (!sizeGiB || sizeGiB <= 0) return 0;
  return Math.min(100, Math.round((usedGiB / sizeGiB) * 100));
};

const formatGiB = (value: number) => {
  if (value >= 1024) return `${(value / 1024).toFixed(1)} TiB`;
  return `${Math.round(value)} GiB`;
};

const Storage = () => {
  const [summary, setSummary] = useState<StorageSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const requestIdRef = useRef(0);

  const load = useCallback(async () => {
    const requestId = ++requestIdRef.current;
    setLoading(true);
    setError(null);
    try {
      const data = await appopsClient.getStorageSummary();
      if (requestId !== requestIdRef.current) return;
      setSummary(data);
    } catch (loadError) {
      if (requestId !== requestIdRef.current) return;
      setError(formatOperatorError(loadError, "Storage summary laden mislukt."));
    } finally {
      if (requestId === requestIdRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    return () => {
      requestIdRef.current += 1;
    };
  }, [load]);

  const criticalShares = useMemo(() => (summary?.shares || []).filter(share => share.critical || usagePercent(share.usedGiB, share.sizeGiB) >= 85), [summary]);
  const disks = summary?.disks || [];
  const storagePools = summary?.storagePools || [];
  const volumeMounts = summary?.appDataUsage || [];
  const nearFullDisks = disks.filter(disk => usagePercent(disk.usedGiB || 0, disk.sizeGiB || 0) >= 95);
  const nearFullPools = storagePools.filter(pool => (pool.usagePercent ?? usagePercent(pool.usedGiB || 0, pool.sizeGiB || 0)) >= 85);
  const measuredVolumeMounts = volumeMounts.filter(item => typeof item.usedGiB === "number" && item.usedGiB > 0);

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("storage")} />
      </div>
    );
  }

  if (error) {
    return (
      <div className="space-y-6">
        <div className="app-page-header">
          <div>
            <p className="app-kicker mb-2 text-blue-400">Capacity and mount evidence</p>
            <h2>Storage &amp; Volumes</h2>
            <p className="mt-1 text-sm text-slate-400">Read-only overzicht van Unraid-disks, shares, pools en containermounts.</p>
          </div>
        </div>
        <div className="signal-rail rounded-md border border-rose-500/30 bg-rose-500/5 p-5 pl-6">
          <p className="font-display text-base font-semibold text-rose-100">Storagebron niet beschikbaar</p>
          <p className="mt-1 text-sm text-rose-100/75">{error}</p>
          <Button type="button" variant="outline" className="mt-4 border-rose-500/30" onClick={() => void load()}>
            <RefreshCw className="h-4 w-4" /> Opnieuw laden
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Capacity and mount evidence</p>
          <h2>Storage &amp; Volumes</h2>
          <p className="mt-1 text-sm text-slate-400">Read-only overzicht van Unraid-disks, shares, pools en containermounts.</p>
        </div>
        <Button asChild variant="outline" className="border-slate-800 bg-slate-900 text-slate-200">
          <Link to="/policies">Bekijk volume policies</Link>
        </Button>
      </div>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-5">
        <Card className="border-slate-800 bg-slate-900/50">
          <CardContent className="flex items-center justify-between p-5">
            <div>
              <p className="text-[10px] font-bold uppercase text-slate-500">Array usage</p>
              <p className="text-2xl font-bold text-white">{summary?.arrayUsage ?? 0}%</p>
            </div>
            <HardDrive className="h-8 w-8 text-blue-400" />
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardContent className="flex items-center justify-between p-5">
            <div>
              <p className="text-[10px] font-bold uppercase text-slate-500">Cache usage</p>
              <p className="text-2xl font-bold text-white">{summary?.cacheUsage ?? 0}%</p>
            </div>
            <Database className="h-8 w-8 text-emerald-400" />
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardContent className="flex items-center justify-between p-5">
            <div>
              <p className="text-[10px] font-bold uppercase text-slate-500">Data disks</p>
              <p className="text-2xl font-bold text-white">{disks.length}</p>
            </div>
            <Server className="h-8 w-8 text-cyan-400" />
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardContent className="flex items-center justify-between p-5">
            <div>
              <p className="text-[10px] font-bold uppercase text-slate-500">Pools</p>
              <p className="text-2xl font-bold text-white">{storagePools.length}</p>
            </div>
            <Database className="h-8 w-8 text-violet-400" />
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardContent className="flex items-center justify-between p-5">
            <div>
              <p className="text-[10px] font-bold uppercase text-slate-500">Volume mounts</p>
              <p className="text-2xl font-bold text-white">{volumeMounts.length}</p>
            </div>
            <EyeOff className="h-8 w-8 text-slate-500" />
          </CardContent>
        </Card>
      </div>

      <Card className="border-blue-500/20 bg-blue-500/5">
        <CardContent className="grid gap-4 p-5 md:grid-cols-2 xl:grid-cols-4">
          <div>
            <p className="text-[10px] font-bold uppercase tracking-wider text-blue-200/70">Storage focus</p>
            <p className="mt-1 text-sm font-bold text-blue-100">
              {nearFullDisks.length > 0 || criticalShares.length > 0 ? "Capaciteitsdruk vraagt aandacht" : "Geen kritieke storage-druk uit live bronnen"}
            </p>
          </div>
          <div className="rounded border border-slate-800 bg-slate-950/70 p-3">
            <p className="text-[10px] font-bold uppercase text-slate-500">Near-full disks/pools</p>
            <p className="mt-1 text-2xl font-black text-white">{nearFullDisks.length + nearFullPools.length}</p>
          </div>
          <div className="rounded border border-slate-800 bg-slate-950/70 p-3">
            <p className="text-[10px] font-bold uppercase text-slate-500">Critical shares</p>
            <p className="mt-1 text-2xl font-black text-white">{criticalShares.length}</p>
          </div>
          <div className="rounded border border-slate-800 bg-slate-950/70 p-3">
            <p className="text-[10px] font-bold uppercase text-slate-500">Measured mounts</p>
            <p className="mt-1 text-2xl font-black text-white">{measuredVolumeMounts.length}/{volumeMounts.length}</p>
            <p className="mt-1 text-[10px] text-slate-500">Ontdekte mounts zonder betrouwbare usage blijven als hint zichtbaar.</p>
          </div>
        </CardContent>
      </Card>

      {(summary?.sourceWarnings || []).length > 0 && (
        <Card className="border-amber-500/20 bg-amber-500/5">
          <CardContent className="flex items-start gap-3 p-4 text-sm text-amber-100">
            <AlertTriangle className="mt-0.5 h-5 w-5 text-amber-300" />
            <div>
              <p className="font-bold">Storage data deels geladen.</p>
              <p className="mt-1 text-xs text-amber-200/80">Portainer volume hints blijven zichtbaar, maar Unraid share/disk usage kan ontbreken door API schema-afwijkingen.</p>
              <ul className="mt-2 space-y-1 text-xs text-amber-100/70">
                {summary?.sourceWarnings?.slice(0, 4).map(warning => (
                  <li key={`${warning.source}-${warning.surface}`}>{warning.source}/{warning.surface}: {warning.reason}</li>
                ))}
              </ul>
            </div>
          </CardContent>
        </Card>
      )}

      {disks.length > 0 && (
        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Unraid Disks</CardTitle></CardHeader>
          <CardContent className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4 2xl:grid-cols-5">
            {disks.map(disk => {
              const usage = usagePercent(disk.usedGiB || 0, disk.sizeGiB || 0);
              const status = disk.healthy === false || disk.status.toLowerCase().includes("warning") ? "warning" : "healthy";
              return (
                <div key={disk.name} className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <p className="truncate text-sm font-bold text-slate-100">{disk.name}</p>
                      <p className="mt-1 text-[10px] uppercase text-slate-500">{disk.type || disk.status}</p>
                    </div>
                    <StatusChip status={status} className="scale-75 origin-right" />
                  </div>
                  {disk.sizeGiB ? (
                    <div className="mt-4 space-y-2">
                      <div className="flex justify-between text-[10px] font-bold uppercase">
                        <span className="text-slate-500">Usage: {usage}%</span>
                        <span className="text-slate-300">{formatGiB(disk.usedGiB || 0)} / {formatGiB(disk.sizeGiB)}</span>
                      </div>
                      <Progress value={usage} className="h-1.5 bg-slate-900" />
                    </div>
                  ) : (
                    <p className="mt-4 text-[10px] text-slate-500">Status beschikbaar; size/usage niet geleverd door Unraid GraphQL.</p>
                  )}
                </div>
              );
            })}
          </CardContent>
        </Card>
      )}

      {storagePools.length > 0 && (
        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Unraid Storage Pools</CardTitle></CardHeader>
          <CardContent className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4 2xl:grid-cols-5">
            {storagePools.map(pool => {
              const usage = pool.usagePercent ?? usagePercent(pool.usedGiB || 0, pool.sizeGiB || 0);
              const status = pool.healthy === false || pool.status.toLowerCase().includes("warning") || usage >= 85 ? "warning" : "healthy";
              return (
                <div key={pool.name} className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <p className="truncate text-sm font-bold text-slate-100">{pool.name}</p>
                      <p className="mt-1 text-[10px] uppercase text-slate-500">{pool.type || pool.status}</p>
                    </div>
                    <StatusChip status={status} className="scale-75 origin-right" />
                  </div>
                  {pool.sizeGiB ? (
                    <div className="mt-4 space-y-2">
                      <div className="flex justify-between text-[10px] font-bold uppercase">
                        <span className="text-slate-500">Usage: {usage}%</span>
                        <span className="text-slate-300">{formatGiB(pool.usedGiB || 0)} / {formatGiB(pool.sizeGiB)}</span>
                      </div>
                      <Progress value={usage} className="h-1.5 bg-slate-900" />
                    </div>
                  ) : (
                    <p className="mt-4 text-[10px] text-slate-500">Poolstatus beschikbaar; size/usage niet geleverd door Unraid GraphQL.</p>
                  )}
                </div>
              );
            })}
          </CardContent>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4 2xl:grid-cols-5">
        {(summary?.shares || []).map(share => {
          const usage = usagePercent(share.usedGiB, share.sizeGiB);
          const status = share.critical || usage >= 90 ? "warning" : "healthy";
          return (
            <Card key={share.name} className="border-slate-800 bg-slate-900/50">
              <CardContent className="pt-6">
                <div className="mb-4 flex items-center justify-between">
                  <div className="flex min-w-0 items-center gap-3">
                    <Folder className="h-5 w-5 shrink-0 text-blue-500" />
                    <h3 className="truncate font-bold text-slate-100">{share.name}</h3>
                  </div>
                  <StatusChip status={status} className="scale-75 origin-right" />
                </div>
                <div className="space-y-3">
                  <div className="flex justify-between text-[10px] font-bold uppercase">
                    <span className="text-slate-500">Usage: {usage}%</span>
                    <span className="text-slate-300">{formatGiB(share.usedGiB)} / {formatGiB(share.sizeGiB)}</span>
                  </div>
                  <Progress value={usage} className="h-1.5 bg-slate-950" />
                  <p className="text-[9px] font-bold uppercase tracking-widest text-slate-500">{share.critical ? "Critical share" : "Read-only share insight"}</p>
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>

      {(summary?.shares || []).length === 0 && (
        <Card className="border-amber-500/20 bg-amber-500/5">
          <CardContent className="flex items-start gap-3 p-4 text-sm text-amber-100">
            <AlertTriangle className="mt-0.5 h-5 w-5 text-amber-300" />
            <div>
              <p className="font-bold">Geen Unraid share-data beschikbaar.</p>
              <p className="text-xs text-amber-200/80">Configureer of test de Unraid connector in setup om live share usage te tonen.</p>
            </div>
          </CardContent>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1fr)_340px] 2xl:grid-cols-[minmax(0,1fr)_420px]">
        <Card className="min-w-0 overflow-hidden border-slate-800 bg-slate-900/50">
          <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Container Volume Hints</CardTitle></CardHeader>
          <CardContent className="max-w-full overflow-hidden p-0">
            <div className="max-w-full overflow-x-auto">
            <table className="min-w-[760px] w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950">
                  <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">App</th>
                  <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">Volume / container hint</th>
                  <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">Usage</th>
                </tr>
              </thead>
              <tbody>
                {volumeMounts.map(item => (
                  <tr key={`${item.appId}-${item.volume || "volume"}`} className="border-b border-slate-800 transition-colors hover:bg-slate-900/50">
                    <td className="px-6 py-4 text-xs font-bold text-slate-200">
                      <div>{item.appId}</div>
                      {item.container && item.container !== item.appId && <div className="mt-1 text-[10px] font-normal text-slate-500">{item.container}</div>}
                    </td>
                    <td className="px-6 py-4">
                      <div className="font-mono text-xs text-blue-400">{item.volume || "unknown"}</div>
                      {item.share && <div className="mt-1 text-[10px] uppercase tracking-wide text-slate-500">share: {item.share}{item.shareUsagePercent !== null && item.shareUsagePercent !== undefined ? ` (${item.shareUsagePercent}%)` : ""}</div>}
                    </td>
                    <td className="px-6 py-4 text-[10px] font-bold text-slate-500">{item.usedGiB && item.usedGiB > 0 ? formatGiB(item.usedGiB) : "niet gemeten"}</td>
                  </tr>
                ))}
                {volumeMounts.length === 0 && (
                  <tr>
                    <td className="px-6 py-6 text-xs text-slate-500" colSpan={3}>Geen Portainer container hints beschikbaar.</td>
                  </tr>
                )}
              </tbody>
            </table>
            </div>
          </CardContent>
        </Card>

        <div className="min-w-0 space-y-6">
          <Card className="border-amber-500/20 bg-amber-500/5">
            <CardHeader><CardTitle className="flex items-center gap-2 text-sm font-bold text-amber-400"><ShieldAlert className="h-4 w-4" /> Protected Storage</CardTitle></CardHeader>
            <CardContent className="space-y-4">
              {criticalShares.map(share => (
                <div key={share.name} className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                  <p className="mb-1 text-xs font-bold text-slate-200">{share.name}</p>
                  <p className="text-[10px] text-slate-500">volume.delete blijft geblokkeerd; deze pagina voert geen storage-mutaties uit.</p>
                </div>
              ))}
              {criticalShares.length === 0 && <p className="text-xs text-slate-500">Geen kritieke share-waarschuwingen uit live data.</p>}
            </CardContent>
          </Card>

          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Safe Defaults</CardTitle></CardHeader>
            <CardContent className="space-y-3 text-xs text-slate-400">
              <p>Geen delete, prune, move-storage of shell-acties beschikbaar vanuit Storage V1.</p>
              <p>Orphaned volumes worden alleen gerapporteerd wanneer een read-only bron ze betrouwbaar kan leveren.</p>
              <p>Wanneer Unraid shares ontbreken, blijven Portainer mount hints zichtbaar als container volume context.</p>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
};

export default Storage;
