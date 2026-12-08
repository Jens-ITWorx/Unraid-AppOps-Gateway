import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { appopsClient } from "@/api/appopsClient";
import { AuditEvent } from "@/types/appops";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { StatusChip } from "@/components/StatusChip";
import { RiskBadge } from "@/components/RiskBadge";
import { Button } from "@/components/ui/button";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { Search, FileJson, FileText, History, Info, ChevronRight, Shield, Zap, ListChecks, ArrowRight } from "lucide-react";
import { Input } from "@/components/ui/input";
import { showSuccess, showError } from "@/utils/toast";
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { cn } from "@/lib/utils";
import { buildAuditEmptyState, filterAuditLogs, getVisibleAuditLogs } from "@/lib/auditLogView";
import { buildAuditEventDetailView } from "@/lib/auditEventDetailView";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { formatOperatorError } from "@/lib/operatorError";

const AUDIT_PAGE_SIZE = 200;

const Audit = () => {
  const [logs, setLogs] = useState<AuditEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchParams, setSearchParams] = useSearchParams();
  const [search, setSearch] = useState(searchParams.get("query") || "");
  const [filterSource, setFilterSource] = useState<string>('all');
  const [expanded, setExpanded] = useState(false);
  const [error, setError] = useState("");
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);

  useEffect(() => {
    let mounted = true;
    appopsClient.getAuditLogs(AUDIT_PAGE_SIZE)
      .then(data => {
        if (!mounted) return;
        setLogs(data);
        setHasMore(data.length === AUDIT_PAGE_SIZE);
        setError("");
      })
      .catch(loadError => {
        if (!mounted) return;
        setLogs([]);
        setError(formatOperatorError(loadError, "Audit logs laden mislukt."));
      })
      .finally(() => {
        if (!mounted) return;
        setLoading(false);
      });

    return () => {
      mounted = false;
    };
  }, []);

  const loadOlder = async () => {
    setLoadingMore(true);
    try {
      const older = await appopsClient.getAuditLogs(AUDIT_PAGE_SIZE, logs.length);
      setLogs(previous => [...previous, ...older]);
      setHasMore(older.length === AUDIT_PAGE_SIZE);
    } catch (loadError) {
      showError(formatOperatorError(loadError, "Oudere audit-events laden mislukt."));
    } finally {
      setLoadingMore(false);
    }
  };

  const handleExport = async (format: string) => {
    try {
      const result = await appopsClient.exportAudit(format);
      if (result.success || result.result === 'success') {
        showSuccess(result.message);
        return;
      }
      showError(result.message);
    } catch (exportError) {
      showError(formatOperatorError(exportError, "Audit exporteren mislukt."));
    }
  };

  const updateSearch = (value: string) => {
    setSearch(value);
    const nextParams = new URLSearchParams(searchParams);
    if (value.trim()) nextParams.set("query", value);
    else nextParams.delete("query");
    setSearchParams(nextParams, { replace: true });
  };

  const filtered = filterAuditLogs(logs, { query: search, source: filterSource });
  const visibleLogs = getVisibleAuditLogs(filtered, { expanded });
  const hiddenCount = filtered.length - visibleLogs.length;
  const emptyState = !error && visibleLogs.length === 0
    ? buildAuditEmptyState({ totalLogs: logs.length, filteredLogs: filtered.length, query: search, source: filterSource })
    : null;

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("audit")} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Immutable evidence ledger</p>
          <h2>Audit Log</h2>
          <p className="mt-1 text-sm text-slate-400">Onweerlegbare geschiedenis van alle systeemacties.</p>
        </div>
        <div className="flex w-full flex-col gap-2 sm:flex-row sm:flex-wrap lg:w-auto lg:justify-end">
          <Button onClick={() => handleExport('json')} variant="outline" size="sm" className="bg-slate-900 border-slate-800 text-slate-300">
            <FileJson className="w-4 h-4 mr-2" /> JSON
          </Button>
          <Button onClick={() => handleExport('csv')} variant="outline" size="sm" className="bg-slate-900 border-slate-800 text-slate-300">
            <FileText className="w-4 h-4 mr-2" /> CSV
          </Button>
        </div>
      </div>

      <div className="mb-6 flex flex-col gap-4 lg:flex-row">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
          <Input 
            placeholder="Zoek in logs..." 
            className="pl-10 bg-slate-900 border-slate-800 text-slate-200"
            value={search}
            onChange={(e) => updateSearch(e.target.value)}
          />
        </div>
        <div className="flex flex-wrap gap-2">
          {['all', 'manual', 'voice', 'automation', 'system'].map(s => (
            <Button 
              key={s}
              variant="outline" 
              size="sm"
              className={cn("bg-slate-900 border-slate-800 text-[10px] uppercase font-bold", filterSource === s && "border-blue-500 text-blue-400")}
              onClick={() => setFilterSource(s)}
            >
              {s}
            </Button>
          ))}
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/20 bg-rose-500/5 p-4 text-sm text-rose-200">
          {error}
        </div>
      )}

      <div className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-slate-900/50 p-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="text-sm font-bold text-slate-200">
            Toont {visibleLogs.length} van {filtered.length} events
          </p>
          <p className="text-xs text-slate-500">
            De laatste events blijven standaard beperkt zodat dit scherm snel navigeerbaar blijft.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            size="sm"
            className="border-slate-800 bg-slate-950 text-slate-300"
            disabled={filtered.length <= visibleLogs.length && !expanded}
            onClick={() => setExpanded(previous => !previous)}
          >
            {expanded ? "Beperk tot 100" : hiddenCount > 0 ? `Toon alle ${filtered.length}` : "Alles zichtbaar"}
          </Button>
          <Button
            variant="outline"
            size="sm"
            className="border-slate-800 bg-slate-950 text-slate-300"
            disabled={!hasMore || loadingMore}
            onClick={loadOlder}
          >
            {loadingMore ? "Laden…" : hasMore ? "Laad oudere events" : "Volledige historie geladen"}
          </Button>
        </div>
      </div>

      <div className="bg-slate-900/50 border border-slate-800 rounded-xl overflow-hidden">
        <Table>
          <TableHeader className="bg-slate-950">
            <TableRow className="border-slate-800 hover:bg-transparent">
              <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Tijdstip</TableHead>
              <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Gebruiker / Bron</TableHead>
              <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Actie</TableHead>
              <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Target</TableHead>
              <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Resultaat</TableHead>
              <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500 text-right">Details</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {emptyState && (
              <TableRow className="border-slate-800 hover:bg-transparent">
                <TableCell colSpan={6} className="px-6 py-16">
                  <div className="mx-auto flex max-w-2xl flex-col items-center text-center">
                    <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-lg border border-slate-800 bg-slate-950 text-slate-500">
                      <History className="h-5 w-5" />
                    </div>
                    <p className="text-base font-bold text-slate-100">{emptyState.title}</p>
                    <p className="mt-2 text-sm leading-6 text-slate-400">{emptyState.message}</p>
                    {emptyState.actions.length > 0 && (
                      <div className="mt-5 flex flex-wrap justify-center gap-2">
                        {emptyState.actions.map(action => (
                          <Button key={action.href} asChild variant="outline" size="sm" className="border-slate-800 bg-slate-950 text-slate-200">
                            <Link
                              to={action.href}
                              onClick={() => {
                                if (action.href === "/audit") {
                                  setSearch("");
                                  setFilterSource("all");
                                }
                              }}
                            >
                              {action.label}
                            </Link>
                          </Button>
                        ))}
                      </div>
                    )}
                  </div>
                </TableCell>
              </TableRow>
            )}
            {!emptyState && visibleLogs.map((log) => {
              const detail = buildAuditEventDetailView(log);

              return (
              <TableRow key={log.id} className="border-slate-800 hover:bg-slate-900/50 transition-colors">
                <TableCell className="text-xs text-slate-400 font-mono">
                  {new Date(log.time).toLocaleString()}
                </TableCell>
                <TableCell>
                  <div className="flex flex-col">
                    <span className="text-xs font-bold text-slate-200">{log.user}</span>
                    <span className="text-[10px] text-slate-500 uppercase">{log.source}</span>
                  </div>
                </TableCell>
                <TableCell className="text-xs font-bold text-blue-400 uppercase tracking-tight">
                  {log.action}
                </TableCell>
                <TableCell className="text-xs text-slate-300">
                  {log.target}
                </TableCell>
                <TableCell>
                  <StatusChip status={log.result} className="scale-90 origin-left" />
                </TableCell>
                <TableCell className="text-right">
                  <Sheet>
                    <SheetTrigger asChild>
                      <Button variant="ghost" size="icon" className="h-8 w-8 text-slate-500">
                        <ChevronRight className="w-4 h-4" />
                      </Button>
                    </SheetTrigger>
                    <SheetContent className="w-full border-l-slate-800 bg-slate-950 text-slate-200 sm:max-w-[560px]">
                      <SheetHeader>
                        <SheetTitle className="text-white flex items-center gap-2">
                          <History className="w-5 h-5 text-blue-500" /> Audit Event Detail
                        </SheetTitle>
                      </SheetHeader>
                      <div className="mt-8 space-y-8">
                        <div className="grid grid-cols-2 gap-4">
                          <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                            <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Event ID</p>
                            <p className="text-xs font-mono text-slate-200">{log.id}</p>
                          </div>
                          <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                            <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Duration</p>
                            <p className="text-xs font-mono text-slate-200">{log.duration || 'N/A'}</p>
                          </div>
                        </div>

                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          {detail.summaryRows.map(row => (
                            <div key={row.label} className="rounded-lg border border-slate-800 bg-slate-900 p-3">
                              <p className="mb-1 text-[10px] font-bold uppercase text-slate-500">{row.label}</p>
                              <p className="break-words text-xs font-semibold text-slate-200">{row.value}</p>
                            </div>
                          ))}
                        </div>

                        <div className="space-y-4">
                          <div className="flex items-center gap-3">
                            <Shield className="w-4 h-4 text-blue-500" />
                            <h4 className="text-sm font-bold text-white">Policy Decision</h4>
                          </div>
                          <div className="p-4 rounded-lg bg-slate-900 border border-slate-800">
                            <div className="flex justify-between items-center mb-3">
                              <span className="text-xs text-slate-400">Decision</span>
                              <span className={cn(
                                "text-[10px] font-bold uppercase px-2 py-0.5 rounded border",
                                log.policy === 'allowed' ? "bg-emerald-500/10 text-emerald-500 border-emerald-500/20" : "bg-rose-500/10 text-rose-500 border-rose-500/20"
                              )}>{log.policy}</span>
                            </div>
                            <p className="text-xs text-slate-400 italic">"{detail.reason}"</p>
                          </div>
                        </div>

                        {detail.plan.length > 0 && (
                          <div className="space-y-4">
                            <div className="flex items-center gap-3">
                              <Zap className="w-4 h-4 text-amber-500" />
                              <h4 className="text-sm font-bold text-white">Execution Plan</h4>
                            </div>
                            <div className="bg-slate-900 rounded-lg p-4 border border-slate-800 space-y-2">
                              {detail.plan.map((step, idx) => (
                                <div key={idx} className="flex items-center gap-3 text-xs text-slate-400">
                                  <span className="text-slate-600 font-mono">{idx + 1}.</span>
                                  {step}
                                </div>
                              ))}
                            </div>
                          </div>
                        )}

                        {detail.postChecks.length > 0 && (
                          <div className="space-y-4">
                            <div className="flex items-center gap-3">
                              <ListChecks className="w-4 h-4 text-emerald-500" />
                              <h4 className="text-sm font-bold text-white">Post-checks</h4>
                            </div>
                            <div className="space-y-2 rounded-lg border border-slate-800 bg-slate-900 p-4">
                              {detail.postChecks.map((check, idx) => (
                                <div key={`${check}-${idx}`} className="flex items-center gap-3 text-xs text-slate-400">
                                  <span className="text-slate-600 font-mono">{idx + 1}.</span>
                                  {check}
                                </div>
                              ))}
                            </div>
                          </div>
                        )}

                        {detail.stateTransition && (
                          <div className="space-y-4">
                            <div className="flex items-center gap-3">
                              <ArrowRight className="w-4 h-4 text-blue-500" />
                              <h4 className="text-sm font-bold text-white">State Transition</h4>
                            </div>
                            <div className="grid grid-cols-[1fr_auto_1fr] items-center gap-3 rounded-lg border border-slate-800 bg-slate-900 p-4">
                              <div>
                                <p className="mb-1 text-[10px] font-bold uppercase text-slate-500">Before</p>
                                <p className="break-words text-xs font-mono text-slate-300">{detail.stateTransition.before}</p>
                              </div>
                              <ArrowRight className="h-4 w-4 text-slate-600" />
                              <div>
                                <p className="mb-1 text-[10px] font-bold uppercase text-slate-500">After</p>
                                <p className="break-words text-xs font-mono text-slate-300">{detail.stateTransition.after}</p>
                              </div>
                            </div>
                          </div>
                        )}

                        <div className="space-y-4">
                          <div className="flex items-center gap-3">
                            <Info className="w-4 h-4 text-slate-500" />
                            <h4 className="text-sm font-bold text-white">Metadata</h4>
                          </div>
                          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900 p-4 font-mono text-[10px] text-slate-500">
                            <pre>{JSON.stringify(detail.metadata, null, 2)}</pre>
                          </div>
                        </div>
                      </div>
                    </SheetContent>
                  </Sheet>
                </TableCell>
              </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </div>
    </div>
  );
};

export default Audit;
