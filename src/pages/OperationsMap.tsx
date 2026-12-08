import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { appopsClient } from "@/api/appopsClient";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { AlertTriangle, ArrowRight, Database, Globe, Info, Lock, Shield, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { buildOperationMapEmptyState, buildOperationMapSourceSummary, filterOperationMap, getOperationImpact, type OperationImpactFilter, type OperationMapData } from "@/lib/operationMapView";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { formatOperatorError } from "@/lib/operatorError";

const nodeHintClass = (name: string): string => {
  if (name === 'PostgreSQL' || name === 'Database') {
    return 'bg-indigo-600/10 border-indigo-500/30 text-indigo-300';
  }
  if (name === 'Policy Engine') {
    return 'bg-rose-600/10 border-rose-500/30 text-rose-300';
  }
  if (name === 'Secret Store') {
    return 'bg-amber-600/10 border-amber-500/30 text-amber-300';
  }
  if (name === 'Connector Registry') {
    return 'bg-cyan-600/10 border-cyan-500/30 text-cyan-300';
  }
  if (name.includes('Proxy') || name === 'Nginx Proxy Manager') {
    return 'bg-blue-600/10 border-blue-500/30 text-blue-300';
  }
  if (name === 'Authentik') {
    return 'bg-amber-600/10 border-amber-500/30 text-amber-300';
  }
  if (name.includes('Widefrog') || name.includes('Jellyfin') || name.includes('Home Assistant') || name.includes('Sonarr') || name.includes('Gitea')) {
    return 'bg-emerald-600/10 border-emerald-500/30 text-emerald-300';
  }
  if (name.includes('Media') || name.includes('Shares')) {
    return 'bg-slate-900 border-slate-800 text-slate-200';
  }
  return 'bg-slate-900 border-slate-800 text-slate-200';
};

const impactLabel = (impact: ReturnType<typeof getOperationImpact>): 'HIGH IMPACT' | 'MEDIUM IMPACT' | 'LOW IMPACT' => (
  impact === 'high' ? 'HIGH IMPACT' : impact === 'medium' ? 'MEDIUM IMPACT' : 'LOW IMPACT'
);

const impactColor = (impact: ReturnType<typeof getOperationImpact>): string => (
  impact === 'high' ? 'text-rose-500' : impact === 'medium' ? 'text-amber-500' : 'text-emerald-500'
);

const OperationsMap = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const [mapData, setMapData] = useState<OperationMapData>({ nodes: [], edges: [] });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [queryInput, setQueryInput] = useState((searchParams.get("query") || "").trim());
  const [impactFilter, setImpactFilter] = useState<OperationImpactFilter>("all");
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const query = (searchParams.get("query") || "").trim();

  useEffect(() => {
    let mounted = true;

    const load = async () => {
      try {
        const data = await appopsClient.getOperationMap();
        if (mounted) {
          setMapData(data);
          setLoading(false);
        }
      } catch (loadError) {
        if (mounted) {
          setError(formatOperatorError(loadError, "Operations map laden mislukt."));
          setLoading(false);
        }
      }
    };

    load();

    return () => {
      mounted = false;
    };
  }, []);

  useEffect(() => {
    setQueryInput(query);
  }, [query]);

  const visibleMap = filterOperationMap(mapData, { query, impact: impactFilter });
  const focusedEdges = selectedNode
    ? visibleMap.edges.filter(edge => edge.from === selectedNode || edge.to === selectedNode)
    : visibleMap.edges;
  const relatedNodes = selectedNode
    ? Array.from(new Set(focusedEdges.flatMap(edge => [edge.from, edge.to]).filter(node => node !== selectedNode)))
    : [];
  const sourceSummary = buildOperationMapSourceSummary(mapData);
  const emptyState = visibleMap.edges.length === 0
    ? buildOperationMapEmptyState({
        totalEdges: mapData.edges.length,
        visibleEdges: visibleMap.edges.length,
        query,
        impact: impactFilter,
      })
    : null;
  const resetFilters = () => {
    setQueryInput("");
    setImpactFilter("all");
    setSearchParams({});
    setSelectedNode(null);
  };
  const applyQuery = () => {
    const next = queryInput.trim();
    setSearchParams(next ? { query: next } : {});
  };

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("operations_map")} />
      </div>
    );
  }

  if (error) {
    return (
      <div className="space-y-6">
        <div className="app-page-header">
          <div>
            <p className="app-kicker mb-2 text-blue-400">Verified topology</p>
            <h2>Operations Map</h2>
            <p className="mt-1 text-sm text-slate-400">Visueel overzicht van systeemafhankelijkheden en blast radius.</p>
          </div>
        </div>
        <Card className="border-rose-500/25 bg-rose-500/5">
          <CardContent className="flex items-start gap-3 p-5">
            <AlertTriangle className="h-5 w-5 shrink-0 text-rose-400" />
            <div>
              <h3 className="text-sm font-bold text-rose-100">
                Operations map laden mislukt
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

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Verified topology</p>
          <h2>Operations Map</h2>
          <p className="mt-1 text-sm text-slate-400">Canonical dependencykaart voor apps, connectors, policies en blast radius.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <span className="metric-capsule text-slate-300">{mapData.nodes.length} nodes</span>
          <span className="metric-capsule text-slate-300">{mapData.edges.length} edges</span>
        </div>
      </div>

      <Card className="signal-rail border-blue-500/20 bg-blue-500/5">
        <CardContent className="p-4">
          <div className="flex flex-col gap-4 xl:flex-row xl:items-center xl:justify-between">
            <div className="flex min-w-0 items-start gap-3">
              <div className="rounded border border-blue-500/20 bg-slate-950 p-2 text-blue-300">
                <Info className="h-4 w-4" />
              </div>
              <div className="min-w-0">
                <p className="text-[10px] font-bold uppercase tracking-wider text-cyan-300/80">Broncontext</p>
                <h3 className="mt-1 text-sm font-bold text-slate-100">{sourceSummary.title}</h3>
                <p className="mt-1 max-w-4xl text-xs leading-5 text-slate-400">{sourceSummary.message}</p>
              </div>
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3 xl:min-w-[430px]">
              {sourceSummary.stats.map((stat) => (
                <div key={stat.label} className="rounded border border-slate-800 bg-slate-950 px-3 py-2">
                  <p className="text-[10px] font-bold uppercase text-slate-500">{stat.label}</p>
                  <p className="mt-1 text-sm font-bold text-slate-100">{stat.value}</p>
                </div>
              ))}
            </div>
            <div className="flex flex-wrap gap-2">
              {sourceSummary.actions.map((action) => (
                <Button key={`${action.label}-${action.href}`} size="sm" asChild variant="outline" className="border-cyan-500/20 bg-slate-950 text-cyan-100 hover:bg-slate-900">
                  <Link to={action.href}>{action.label}</Link>
                </Button>
              ))}
            </div>
          </div>
        </CardContent>
      </Card>

      <Card className="border-slate-800 bg-slate-900/50">
        <CardContent className="space-y-4 p-4">
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1fr)_180px_auto_auto]">
            <Input
              value={queryInput}
              onChange={(event) => setQueryInput(event.target.value)}
              onKeyDown={(event) => event.key === "Enter" && applyQuery()}
              placeholder="Zoek node of dependency, bv. authentik, npm, media"
              className="border-slate-800 bg-slate-950"
            />
            <Select value={impactFilter} onValueChange={(value) => setImpactFilter(value as OperationImpactFilter)}>
              <SelectTrigger className="border-slate-800 bg-slate-950 text-slate-200">
                <SelectValue placeholder="Impact" />
              </SelectTrigger>
              <SelectContent className="border-slate-800 bg-slate-950 text-slate-200">
                <SelectItem value="all">Alle impact</SelectItem>
                <SelectItem value="high">High impact</SelectItem>
                <SelectItem value="medium">Medium impact</SelectItem>
                <SelectItem value="low">Low impact</SelectItem>
              </SelectContent>
            </Select>
            <Button type="button" onClick={applyQuery} className="bg-blue-600 hover:bg-blue-500">Filter</Button>
            <Button type="button" variant="outline" onClick={resetFilters} disabled={!query && !queryInput && impactFilter === "all"} className="border-slate-800 bg-slate-950">Reset</Button>
          </div>
          <p className="text-xs text-slate-500">
            {visibleMap.nodes.length} van {mapData.nodes.length} nodes en {visibleMap.edges.length} van {mapData.edges.length} dependency edges zichtbaar
            {query ? ` voor "${query}"` : ""}.
          </p>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[minmax(0,1fr)_360px] 2xl:grid-cols-[minmax(0,1fr)_440px]">
        <div className="min-w-0 space-y-6">
          <Card className="relative min-h-[680px] overflow-hidden border-slate-700 bg-slate-900/50">
            <CardContent className="relative p-5 md:p-6">
              <div className="mb-8 flex flex-wrap gap-3">
                {visibleMap.nodes.map((node, idx) => (
                  <button
                    type="button"
                    key={`${node}-${idx}`}
                    onClick={() => setSelectedNode(current => current === node ? null : node)}
                    className={`min-h-24 min-w-[150px] space-y-2 rounded border p-4 text-center transition-colors hover:border-blue-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${nodeHintClass(node)} ${selectedNode === node ? "border-blue-400 ring-1 ring-blue-400" : ""}`}
                  >
                    <Globe className="w-6 h-6 mx-auto opacity-80" />
                    <p className="text-xs font-bold">{node}</p>
                  </button>
                ))}
                {visibleMap.nodes.length === 0 ? (
                  <p className="text-sm text-slate-500">Geen nodes zichtbaar voor deze selectie.</p>
                ) : null}
              </div>

              <div className="mt-8 border-t border-slate-700 pt-6">
                <h4 className="mb-4 flex items-center gap-2 text-sm font-bold text-blue-400">
                  <Info className="w-4 h-4" />
                  Dependency Insights
                </h4>
                <div className="space-y-3">
                  {focusedEdges.map((edge) => (
                    <div key={`${edge.from}-${edge.to}`} className="flex items-start gap-4 text-xs">
                      <span className="font-bold text-slate-200 w-40">{edge.from}</span>
                      <ArrowRight className="w-3 h-3 text-slate-600 mt-1" />
                      <span className="text-slate-300">{edge.to}</span>
                    </div>
                  ))}
                  {emptyState ? (
                    <div className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-4">
                      <p className="text-sm font-bold text-amber-100">{emptyState.title}</p>
                      <p className="mt-1 text-xs leading-5 text-amber-100/75">{emptyState.message}</p>
                      <div className="mt-3 flex flex-wrap gap-2">
                        {emptyState.actions.map(action => {
                          const isReset = action.href === "/operations-map";
                          return (
                            <Button
                              key={`${action.label}-${action.href}`}
                              asChild={!isReset}
                              size="sm"
                              variant={isReset ? "default" : "outline"}
                              className={isReset ? "" : "border-amber-500/20 bg-slate-950/70 text-amber-100 hover:bg-slate-900"}
                              onClick={isReset ? resetFilters : undefined}
                            >
                              {isReset ? <span>{action.label}</span> : <Link to={action.href}>{action.label}</Link>}
                            </Button>
                          );
                        })}
                      </div>
                    </div>
                  ) : null}
                  {mapData.edges.length === 0 && !emptyState ? (
                    <p className="text-xs text-slate-500">Geen afhankelijke links gedetecteerd.</p>
                  ) : null}
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        <div className="min-w-0 space-y-6">
          <Card className="border-slate-700 bg-slate-900">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm font-bold text-amber-400">
                <AlertTriangle className="w-4 h-4" /> Evidence Inspector
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <p className="text-xs text-slate-400 leading-relaxed">
                {selectedNode ? `Afhankelijkheden en mogelijke impact voor ${selectedNode}.` : "Selecteer een node om directe afhankelijkheden en impact te analyseren."}
              </p>
              {selectedNode && <div className="border-y border-blue-500/20 bg-blue-500/5 py-4"><div className="flex items-start justify-between gap-3"><div><p className="data-label text-blue-300">Geselecteerde node</p><p className="mt-1 text-base font-bold text-white">{selectedNode}</p><p className="mt-2 text-xs text-slate-400">{focusedEdges.length} directe verbinding(en), {relatedNodes.length} gerelateerde node(s).</p></div><Button type="button" variant="ghost" size="icon" onClick={() => setSelectedNode(null)} aria-label="Wis nodeselectie"><X className="h-4 w-4" /></Button></div><div className="mt-3 flex flex-wrap gap-2"><Button asChild size="sm" variant="outline"><Link to={`/apps/${encodeURIComponent(selectedNode.toLowerCase().replace(/\s+/g, "_"))}`}>Open appcontext</Link></Button><Button asChild size="sm" variant="outline"><Link to={`/audit?query=${encodeURIComponent(selectedNode)}`}>Open audit</Link></Button></div></div>}
              <div className="space-y-3 border-b border-slate-800 py-4">
                <p className="text-[10px] font-bold text-slate-500 uppercase mb-2">Kritieke Paden</p>
                {focusedEdges.map((edge) => {
                  const impact = getOperationImpact(edge);
                  return (
                    <div key={`${edge.from}-${edge.to}-impact`} className="flex items-center justify-between text-xs">
                      <span className="text-slate-300">{edge.from} <span className="text-slate-500">{"->"}</span> {edge.to}</span>
                      <span className={`font-bold ${impactColor(impact)}`}>{impactLabel(impact)}</span>
                    </div>
                  );
                })}
                {focusedEdges.length === 0 ? (
                  <p className="text-xs text-slate-500">Geen risicoconnexies beschikbaar.</p>
                ) : null}
              </div>
              <div className="pt-1">
                <p className="text-[10px] font-bold text-slate-500 uppercase mb-2">Legenda</p>
                <div className="space-y-2 text-xs">
                  <p className="flex items-center gap-2 text-slate-300"><Database className="w-3 h-3 text-indigo-400" /> Datalaag</p>
                  <p className="flex items-center gap-2 text-slate-300"><Lock className="w-3 h-3 text-amber-400" /> Auth / Policy</p>
                  <p className="flex items-center gap-2 text-slate-300"><Shield className="w-3 h-3 text-emerald-400" /> Applicatielaag</p>
                </div>
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
};

export default OperationsMap;

