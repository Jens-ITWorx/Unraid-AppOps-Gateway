import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { appopsClient } from "@/api/appopsClient";
import { Playbook } from "@/types/appops";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { AlertTriangle, PlayCircle, Info, ListChecks, Lock, Search } from "lucide-react";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { RiskBadge } from "@/components/RiskBadge";
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { buildPlaybookEmptyState, filterPlaybooks } from "@/lib/playbookView";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { Input } from "@/components/ui/input";
import { formatOperatorError } from "@/lib/operatorError";

const Playbooks = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [riskFilter, setRiskFilter] = useState("all");
  const [sourceFilter, setSourceFilter] = useState("all");

  const query = (searchParams.get("query") || "").trim();
  const updateQuery = (value: string) => {
    const next = new URLSearchParams(searchParams);
    if (value.trim()) next.set("query", value);
    else next.delete("query");
    setSearchParams(next);
  };

  useEffect(() => {
    let mounted = true;
    const load = async () => {
      try {
        const data = await appopsClient.getPlaybooks();
        if (!mounted) return;
        setPlaybooks(data);
        setError(null);
      } catch (loadError) {
        if (!mounted) return;
        setError(formatOperatorError(loadError, "Playbooks laden mislukt."));
      } finally {
        if (mounted) setLoading(false);
      }
    };
    void load();
    return () => {
      mounted = false;
    };
  }, []);

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("playbooks")} />
      </div>
    );
  }
  if (error) {
    return (
      <div className="space-y-6">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white">Playbooks</h2>
          <p className="text-slate-400 mt-1">Read-only catalogus van veilige procedures en benodigde guardrails.</p>
        </div>
        <Card className="border-rose-500/25 bg-rose-500/5">
          <CardContent className="flex items-start gap-3 p-5">
            <AlertTriangle className="h-5 w-5 shrink-0 text-rose-400" />
            <div>
              <h3 className="text-sm font-bold text-rose-100">
                Playbooks laden mislukt
              </h3>
              <p className="mt-2 text-sm leading-6 text-rose-100/80">
                {error}
              </p>
            </div>
          </CardContent>
        </Card>
      </div>
    );
  }

  const visiblePlaybooks = filterPlaybooks(playbooks, { query, risk: riskFilter, source: sourceFilter });
  const emptyState = visiblePlaybooks.length === 0
    ? buildPlaybookEmptyState({
        totalPlaybooks: playbooks.length,
        visiblePlaybooks: visiblePlaybooks.length,
        query,
        risk: riskFilter,
        source: sourceFilter,
      })
    : null;

  const resetFilters = () => {
    setRiskFilter("all");
    setSourceFilter("all");
    setSearchParams({});
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 xl:flex-row xl:items-end xl:justify-between">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white">Playbooks</h2>
          <p className="text-slate-400 mt-1">Operationele draaiboeken voor live findings, policy checks en veilige follow-up.</p>
        </div>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-end">
          <div className="relative w-full sm:w-64">
            <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <Input
              value={query}
              onChange={(event) => updateQuery(event.target.value)}
              placeholder="Zoek playbooks..."
              className="border-slate-800 bg-slate-950 pl-9 text-slate-200"
            />
          </div>
          <Select value={riskFilter} onValueChange={setRiskFilter}>
            <SelectTrigger className="w-full border-slate-800 bg-slate-950 text-slate-200 sm:w-[160px]">
              <SelectValue placeholder="Risk" />
            </SelectTrigger>
            <SelectContent className="border-slate-800 bg-slate-950 text-slate-200">
              <SelectItem value="all">Alle risks</SelectItem>
              <SelectItem value="low">Low</SelectItem>
              <SelectItem value="medium">Medium</SelectItem>
              <SelectItem value="high">High</SelectItem>
              <SelectItem value="critical">Critical</SelectItem>
            </SelectContent>
          </Select>
          <Select value={sourceFilter} onValueChange={setSourceFilter}>
            <SelectTrigger className="w-full border-slate-800 bg-slate-950 text-slate-200 sm:w-[180px]">
              <SelectValue placeholder="Source" />
            </SelectTrigger>
            <SelectContent className="border-slate-800 bg-slate-950 text-slate-200">
              <SelectItem value="all">Alle sources</SelectItem>
              <SelectItem value="manual">Manual</SelectItem>
              <SelectItem value="voice">Voice</SelectItem>
              <SelectItem value="automation">Automation</SelectItem>
              <SelectItem value="system">System</SelectItem>
            </SelectContent>
          </Select>
          <Badge variant="outline" className="w-fit border-blue-500/30 bg-blue-500/10 px-3 py-2 text-blue-200">
            <Lock className="mr-2 h-3 w-3" /> Catalogus only
          </Badge>
        </div>
      </div>

      {(query || riskFilter !== "all" || sourceFilter !== "all") && (
        <Card className="border-blue-500/20 bg-blue-500/5">
          <CardContent className="flex flex-col gap-4 p-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <p className="text-sm font-bold text-blue-100">Gefilterd op playbook context</p>
              <p className="mt-1 text-xs text-blue-100/70">
                {visiblePlaybooks.length} van {playbooks.length} playbooks zichtbaar
                {query ? ` voor "${query}"` : ""}.
              </p>
            </div>
            <Button variant="outline" className="w-full border-blue-500/30 text-blue-100 sm:w-auto" onClick={resetFilters}>
              Toon alles
            </Button>
          </CardContent>
        </Card>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {emptyState && (
          <Card className="border-slate-800 bg-slate-900/50 md:col-span-2">
            <CardContent className="flex flex-col gap-5 p-6">
              <div>
                <h3 className="text-lg font-bold text-slate-100">{emptyState.title}</h3>
                <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-400">{emptyState.message}</p>
              </div>
              <div className="flex flex-wrap gap-3">
                {emptyState.actions.map(action => {
                  const isReset = action.href === "/playbooks";
                  return (
                    <Button
                      key={`${action.label}-${action.href}`}
                      asChild={!isReset}
                      variant={isReset ? "default" : "outline"}
                      className={isReset ? "" : "border-slate-700 text-slate-200"}
                      onClick={isReset ? resetFilters : undefined}
                    >
                      {isReset ? <span>{action.label}</span> : <Link to={action.href}>{action.label}</Link>}
                    </Button>
                  );
                })}
              </div>
            </CardContent>
          </Card>
        )}
        {visiblePlaybooks.map(pb => (
          <Card key={pb.id} className="bg-slate-900/50 border-slate-800 hover:border-slate-700 transition-all group">
            <CardContent className="p-6">
              <div className="flex items-start justify-between mb-4">
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-blue-500/10 flex items-center justify-center text-blue-500">
                    <PlayCircle className="w-6 h-6" />
                  </div>
                  <div>
                    <h3 className="font-bold text-slate-100">{pb.name}</h3>
                    <RiskBadge level={pb.risk} />
                  </div>
                </div>
                <div className="text-right">
                  <p className="text-[10px] font-bold text-emerald-500 uppercase tracking-widest">{pb.successRate}% Success</p>
                  <Sheet>
                    <SheetTrigger asChild>
                      <Button variant="ghost" size="sm" className="h-6 text-[9px] uppercase font-bold text-slate-500">Details</Button>
                    </SheetTrigger>
                    <SheetContent className="bg-slate-950 border-l-slate-800 text-slate-200 w-[500px]">
                      <SheetHeader>
                        <SheetTitle className="text-white flex items-center gap-2">
                          <Info className="w-5 h-5 text-blue-500" /> Playbook Details
                        </SheetTitle>
                      </SheetHeader>
                      <div className="mt-8 space-y-8">
                        <div className="space-y-2">
                          <p className="text-[10px] font-bold text-slate-500 uppercase tracking-widest">Beschrijving</p>
                          <p className="text-sm text-slate-300 leading-relaxed">{pb.description}</p>
                        </div>
                        <div className="space-y-4">
                          <div className="flex items-center gap-2 text-xs font-bold text-slate-400 uppercase tracking-widest">
                            <ListChecks className="w-4 h-4" /> Stappenplan
                          </div>
                          <div className="space-y-2">
                            {pb.steps.map((step, idx) => (
                              <div key={idx} className="flex items-center gap-3 p-3 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-300">
                                <span className="text-slate-600 font-mono">{idx + 1}.</span>
                                {step}
                              </div>
                            ))}
                          </div>
                        </div>
                        <div className="grid grid-cols-2 gap-4">
                          <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                            <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Connectors</p>
                            <p className="text-xs text-slate-200">{pb.requiredConnectors.join(', ')}</p>
                          </div>
                          <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                            <p className="text-[10px] text-slate-500 uppercase font-bold mb-1">Sources</p>
                            <p className="text-xs text-slate-200">{pb.allowedSources.join(', ')}</p>
                          </div>
                        </div>
                      </div>
                    </SheetContent>
                  </Sheet>
                </div>
              </div>

              <p className="text-sm text-slate-400 mb-6 line-clamp-2">{pb.description}</p>

              <div className="flex items-center justify-between pt-4 border-t border-slate-800">
                <div className="flex flex-wrap gap-2">
                  {pb.allowedSources.map(source => (
                    <Badge key={`${pb.id}-${source}`} variant="outline" className="border-slate-700 text-slate-300">{source}</Badge>
                  ))}
                </div>
                <Badge variant="outline" className="border-amber-500/30 bg-amber-500/10 text-amber-200">
                  Execution via policy flow
                </Badge>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
};

export default Playbooks;
