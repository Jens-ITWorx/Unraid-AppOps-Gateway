import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { appopsClient } from "@/api/appopsClient";
import { Incident } from "@/types/appops";
import { Card, CardContent } from "@/components/ui/card";
import { StatusChip } from "@/components/StatusChip";
import { RiskBadge } from "@/components/RiskBadge";
import { Badge } from "@/components/ui/badge";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { cn } from "@/lib/utils";
import { AlertTriangle, Clock, CheckCircle2, Loader2, ChevronRight, BellOff, Eye } from "lucide-react";
import { Button } from "@/components/ui/button";
import { showError, showSuccess } from "@/utils/toast";
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { buildIncidentEmptyState, filterIncidents } from "@/lib/incidentView";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";

const Incidents = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const query = (searchParams.get("query") || "").trim();
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [resolving, setResolving] = useState<string | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [statusFilter, setStatusFilter] = useState("active");
  const [severityFilter, setSeverityFilter] = useState("all");

  useEffect(() => {
    let mounted = true;
    const load = async () => {
      try {
        const data = await appopsClient.getIncidents();
        if (!mounted) return;
        setIncidents(data);
        setError(null);
      } catch (loadError) {
        if (!mounted) return;
        setError(loadError instanceof Error ? loadError : new Error('Incidenten laden mislukt.'));
      } finally {
        if (mounted) setLoading(false);
      }
    };
    void load();
    return () => {
      mounted = false;
    };
  }, []);

  const handleStatusUpdate = async (id: string, status: Incident['status']) => {
    setResolving(id);
    try {
      const result = await appopsClient.updateIncidentStatus(id, status);
      if (!result.success) {
        showError(result.message || 'Statusupdate mislukt.');
        return;
      }
      showSuccess(result.message || 'Incidentstatus bijgewerkt.');
      if (status === 'resolved') {
        setIncidents(prev => prev.filter(i => i.id !== id));
      } else {
        setIncidents(prev => prev.map(i => i.id === id ? { ...i, status } : i));
      }
    } catch (e) {
      setError(e instanceof Error ? e : new Error('Statusupdate mislukt.'));
    }
    setResolving(null);
  };

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("incidents")} />
      </div>
    );
  }
  const visibleIncidents = filterIncidents(incidents, { query, status: statusFilter, severity: severityFilter });
  const emptyState = visibleIncidents.length === 0
    ? buildIncidentEmptyState({ totalIncidents: incidents.length, visibleIncidents: visibleIncidents.length, query, status: statusFilter, severity: severityFilter })
    : null;

  if (error) {
    return (
      <div className="space-y-6">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white">Incidenten</h2>
          <p className="text-slate-400 mt-1">Gedetecteerde afwijkingen en systeemfouten.</p>
        </div>
        <Card className="border-rose-500/25 bg-rose-500/5">
          <CardContent className="flex items-start gap-3 p-5">
            <AlertTriangle className="h-5 w-5 shrink-0 text-rose-400" />
            <div>
              <h3 className="text-sm font-bold text-rose-100">
                Incidenten laden mislukt
              </h3>
              <p className="mt-2 text-sm leading-6 text-rose-100/80">
                {error.message}
              </p>
            </div>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 xl:flex-row xl:items-end xl:justify-between">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white">Incidenten</h2>
          <p className="text-slate-400 mt-1">Gedetecteerde afwijkingen en systeemfouten.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Select value={statusFilter} onValueChange={setStatusFilter}>
            <SelectTrigger className="w-40 border-slate-800 bg-slate-950 text-slate-200">
              <SelectValue placeholder="Status" />
            </SelectTrigger>
            <SelectContent className="border-slate-800 bg-slate-950 text-slate-200">
              {["active", "all", "open", "acknowledged", "muted", "resolved"].map(value => <SelectItem key={value} value={value}>{value}</SelectItem>)}
            </SelectContent>
          </Select>
          <Select value={severityFilter} onValueChange={setSeverityFilter}>
            <SelectTrigger className="w-40 border-slate-800 bg-slate-950 text-slate-200">
              <SelectValue placeholder="Severity" />
            </SelectTrigger>
            <SelectContent className="border-slate-800 bg-slate-950 text-slate-200">
              {["all", "low", "medium", "high", "critical"].map(value => <SelectItem key={value} value={value}>{value}</SelectItem>)}
            </SelectContent>
          </Select>
        </div>
      </div>

      {query && (
        <Card className="border-blue-500/20 bg-blue-500/5">
          <CardContent className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <p className="text-sm font-bold text-blue-100">Gefilterd op incident context</p>
              <p className="mt-1 text-xs text-blue-200/70">{visibleIncidents.length} incident(en) gevonden voor `{query}`.</p>
            </div>
            <Button type="button" variant="outline" size="sm" onClick={() => setSearchParams({})} className="border-blue-500/20 bg-slate-950 text-blue-200 hover:bg-blue-500/10">
              Toon alles
            </Button>
          </CardContent>
        </Card>
      )}

      {emptyState ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 px-6 py-16">
          <div className="mx-auto flex max-w-2xl flex-col items-center text-center">
            <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-slate-800 bg-slate-950 text-emerald-400">
              <CheckCircle2 className="h-5 w-5" />
            </div>
            <p className="text-base font-bold text-slate-100">{emptyState.title}</p>
            <p className="mt-2 text-sm leading-6 text-slate-400">{emptyState.message}</p>
            <div className="mt-5 flex flex-wrap justify-center gap-2">
              {emptyState.actions.map(action => (
                <Button key={`${action.label}-${action.href}`} asChild variant="outline" size="sm" className="border-slate-800 bg-slate-950 text-slate-200">
                  <Link
                    to={action.href}
                    onClick={() => {
                      if (action.href === "/incidents") {
                        setSearchParams({});
                        setStatusFilter("active");
                        setSeverityFilter("all");
                      }
                    }}
                  >
                    {action.label}
                  </Link>
                </Button>
              ))}
            </div>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          {visibleIncidents.map(incident => (
            <Card key={incident.id} className="bg-slate-900/50 border-slate-800 overflow-hidden">
              <div className={cn("h-1 w-full", incident.severity === 'high' ? "bg-rose-500" : "bg-amber-500")} />
              <CardContent className="p-6">
                <div className="flex items-start justify-between mb-6">
                  <div className="flex gap-4">
                    <div className={cn("p-3 rounded-xl", incident.severity === 'high' ? "bg-rose-500/10 text-rose-500" : "bg-amber-500/10 text-amber-500")}>
                      <AlertTriangle className="w-6 h-6" />
                    </div>
                    <div>
                      <div className="flex items-center gap-3 mb-1">
                        <h3 className="text-xl font-bold text-white">{incident.title}</h3>
                        <StatusChip status={incident.status === 'open' ? 'unhealthy' : incident.status === 'acknowledged' ? 'warning' : 'success'} />
                      </div>
                      <p className="text-xs text-slate-500 flex items-center gap-2"><Clock className="w-3 h-3" /> {new Date(incident.detectedTime).toLocaleString()}</p>
                    </div>
                  </div>
                  <div className="flex flex-col items-end gap-2">
                    <RiskBadge level={incident.severity} />
                    <Sheet>
                      <SheetTrigger asChild>
                        <Button variant="ghost" size="sm" className="text-blue-400 h-7 text-[10px] uppercase font-bold">
                          Details <ChevronRight className="w-3 h-3 ml-1" />
                        </Button>
                      </SheetTrigger>
                      <SheetContent className="bg-slate-950 border-l-slate-800 text-slate-200 w-[500px]">
                        <SheetHeader>
                          <SheetTitle className="text-white flex items-center gap-2">
                            <AlertTriangle className="w-5 h-5 text-rose-500" /> Incident Evidence
                          </SheetTitle>
                        </SheetHeader>
                        <div className="mt-8 space-y-8">
                          <div className="p-4 rounded-lg bg-slate-900 border border-slate-800 space-y-4">
                            <div className="flex justify-between text-xs"><span className="text-slate-500">Source</span><span className="text-slate-200 font-bold">{incident.evidence.source}</span></div>
                            <div className="flex justify-between text-xs"><span className="text-slate-500">Check</span><span className="text-slate-200 font-bold">{incident.evidence.check}</span></div>
                            <div className="pt-4 border-t border-slate-800">
                              <p className="text-[10px] font-bold text-slate-500 uppercase mb-2">Observed State</p>
                              <p className="text-sm font-mono text-rose-500">{incident.evidence.observed}</p>
                            </div>
                            <div className="pt-2">
                              <p className="text-[10px] font-bold text-slate-500 uppercase mb-2">Expected State</p>
                              <p className="text-sm font-mono text-emerald-500">{incident.evidence.expected}</p>
                            </div>
                          </div>
                        </div>
                      </SheetContent>
                    </Sheet>
                  </div>
                </div>

                <div className="bg-slate-950 rounded-lg p-4 border border-slate-800 mb-6">
                  <p className="text-[10px] font-bold text-slate-500 uppercase tracking-widest mb-2">Aanbevolen Acties</p>
                  <div className="flex flex-wrap gap-2">
                    {incident.suggestedActions.map((action, idx) => (
                      <Badge key={`${action}-${idx}`} variant="outline" className="border-blue-500/30 bg-blue-500/10 px-3 py-1 text-[10px] font-bold uppercase tracking-wider text-blue-200">
                        {action}
                      </Badge>
                    ))}
                  </div>
                </div>

                <div className="flex items-center justify-between pt-4 border-t border-slate-800">
                  <div className="flex gap-2">
                    <Button 
                      variant="ghost" 
                      size="sm" 
                      className="text-slate-400 hover:text-slate-200"
                      onClick={() => handleStatusUpdate(incident.id, 'acknowledged')}
                    >
                      <Eye className="w-4 h-4 mr-2" /> Acknowledge
                    </Button>
                    <Button 
                      variant="ghost" 
                      size="sm" 
                      className="text-slate-400 hover:text-slate-200"
                      onClick={() => handleStatusUpdate(incident.id, 'muted')}
                    >
                      <BellOff className="w-4 h-4 mr-2" /> Mute
                    </Button>
                  </div>
                  <Button 
                    onClick={() => handleStatusUpdate(incident.id, 'resolved')}
                    disabled={resolving === incident.id}
                    size="sm" 
                    className="bg-emerald-600 hover:bg-emerald-500 text-white"
                  >
                    {resolving === incident.id ? <Loader2 className="w-4 h-4 mr-2 animate-spin" /> : <CheckCircle2 className="w-4 h-4 mr-2" />}
                    Oplossen
                  </Button>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
};

export default Incidents;
