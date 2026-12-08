import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { appopsClient } from "@/api/appopsClient";
import { PolicyRule, PolicyDecision, SourceType } from "@/types/appops";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { AlertCircle, Play, Info, RefreshCw, RotateCcw, Shield, FileSearch, Pencil, Save } from "lucide-react";
import { RiskBadge } from "@/components/RiskBadge";
import { PolicyBadge } from "@/components/PolicyAction";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Link, useSearchParams } from "react-router-dom";
import { buildPolicyEmptyState, filterPolicyRules, type PolicyFilterOptions } from "@/lib/policyView";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import { showError, showSuccess } from "@/utils/toast";
import { formatOperatorError } from "@/lib/operatorError";

const Policies = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const [policies, setPolicies] = useState<PolicyRule[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [riskFilter, setRiskFilter] = useState<PolicyFilterOptions["risk"]>("all");
  const [sourceFilter, setSourceFilter] = useState<PolicyFilterOptions["source"]>("all");
  const [decisionFilter, setDecisionFilter] = useState<PolicyFilterOptions["decision"]>("all");
  const [editing, setEditing] = useState<PolicyRule | null>(null);
  const [saving, setSaving] = useState(false);
  
  const [simSource, setSimSource] = useState<SourceType>('manual');
  const [simAction, setSimAction] = useState<'restart' | 'delete' | 'redeploy'>('restart');
  const [simTarget, setSimTarget] = useState('widefrog');
  const [simResult, setSimResult] = useState<{ decision: PolicyDecision; reason: string } | null>(null);
  const [isSimulating, setIsSimulating] = useState(false);
  const loadIdRef = useRef(0);

  const loadPolicies = useCallback(async () => {
    const loadId = ++loadIdRef.current;
    setLoading(true);
    setLoadError(null);
    try {
      const data = await appopsClient.getPolicies();
      if (loadId !== loadIdRef.current) return;
      setPolicies(data);
    } catch (error) {
      if (loadId !== loadIdRef.current) return;
      setLoadError(formatOperatorError(error, "Policies laden mislukt."));
    } finally {
      if (loadId === loadIdRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadPolicies();
    return () => {
      loadIdRef.current += 1;
    };
  }, [loadPolicies]);

  const query = (searchParams.get("query") || "").trim();
  const visiblePolicies = useMemo(() => filterPolicyRules(policies, {
    query,
    risk: riskFilter,
    source: sourceFilter,
    decision: decisionFilter,
  }), [decisionFilter, policies, query, riskFilter, sourceFilter]);

  const emptyState = visiblePolicies.length === 0
    ? buildPolicyEmptyState({
        totalPolicies: policies.length,
        visiblePolicies: visiblePolicies.length,
        query,
        risk: riskFilter,
        source: sourceFilter,
        decision: decisionFilter,
      })
    : null;

  const resetFilters = () => {
    setRiskFilter("all");
    setSourceFilter("all");
    setDecisionFilter("all");
    setSearchParams({});
  };

  const savePolicy = async () => {
    if (!editing) return;
    setSaving(true);
    try {
      const updated = await appopsClient.updatePolicy(editing.id, {
        voice: editing.voice,
        manual: editing.manual,
        risk: editing.risk,
        reason: editing.reason || "Operator-managed policy rule.",
      });
      setPolicies(current => current.map(policy => policy.id === updated.id ? updated : policy));
      setEditing(null);
      showSuccess("Policy opgeslagen en in Audit geregistreerd.");
    } catch (error) {
      showError(formatOperatorError(error, "Policy opslaan mislukt."));
    } finally {
      setSaving(false);
    }
  };

  const runSimulation = async () => {
    setIsSimulating(true);
    setSimResult(null);

    try {
      const result = await appopsClient.evaluatePolicy(simAction, simTarget, simSource);
      const decision = result.decision === 'allowed' || result.decision === 'approval_required' || result.decision === 'blocked' ? result.decision : 'blocked';
      setSimResult({ decision, reason: result.reason });
    } catch (error) {
      showError(formatOperatorError(error, "Policysimulatie mislukt."));
    } finally {
      setIsSimulating(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="app-page-header">
          <div>
            <p className="app-kicker mb-2 text-blue-400">Governed action boundaries</p>
            <h2>Policy Matrix</h2>
            <p className="mt-1 text-sm text-slate-400">Beslissingsregels en simulatiecontext worden live geladen.</p>
          </div>
        </div>
        <RouteLoadingCard state={buildRouteLoadingState("policies")} />
      </div>
    );
  }

  if (loadError) {
    return (
      <div className="space-y-6">
        <div className="app-page-header">
          <div>
            <p className="app-kicker mb-2 text-blue-400">Governed action boundaries</p>
            <h2>Policy Matrix</h2>
            <p className="mt-1 text-sm text-slate-400">Definieer wie welke actie via welke bron mag uitvoeren.</p>
          </div>
        </div>
        <div className="signal-rail rounded-md border border-rose-500/30 bg-rose-500/5 p-5 pl-6">
          <p className="font-display text-base font-semibold text-rose-100">Policybron niet beschikbaar</p>
          <p className="mt-1 text-sm text-rose-100/75">{loadError}</p>
          <Button type="button" variant="outline" className="mt-4 border-rose-500/30" onClick={() => void loadPolicies()}>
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
          <p className="app-kicker mb-2 text-blue-400">Governed action boundaries</p>
          <h2>Policy Matrix</h2>
          <p className="mt-1 text-sm text-slate-400">Definieer wie welke actie via welke bron mag uitvoeren.</p>
        </div>
        <div className="flex gap-2">
          <Button asChild variant="outline" className="bg-slate-900 border-slate-800 text-slate-300 hover:bg-slate-800">
            <Link to="/ai/security-reviewer"><FileSearch className="w-4 h-4 mr-2" /> AI Review</Link>
          </Button>
          <Button asChild variant="outline" className="bg-slate-900 border-slate-800 text-slate-300 hover:bg-slate-800">
            <Link to="/ai/remediation-planner"><FileSearch className="w-4 h-4 mr-2" /> Planner</Link>
          </Button>
        </div>
      </div>

      <Card className="border-slate-800 bg-slate-900/50">
        <CardContent className="space-y-4 p-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <Select value={riskFilter} onValueChange={(value) => setRiskFilter(value as PolicyFilterOptions["risk"])}>
              <SelectTrigger className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectValue placeholder="Risk" />
              </SelectTrigger>
              <SelectContent className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectItem value="all">Alle risks</SelectItem>
                <SelectItem value="critical">Critical</SelectItem>
                <SelectItem value="high">High</SelectItem>
                <SelectItem value="medium">Medium</SelectItem>
                <SelectItem value="low">Low</SelectItem>
              </SelectContent>
            </Select>
            <Select value={sourceFilter} onValueChange={(value) => setSourceFilter(value as PolicyFilterOptions["source"])}>
              <SelectTrigger className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectValue placeholder="Source" />
              </SelectTrigger>
              <SelectContent className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectItem value="all">Voice + Manual</SelectItem>
                <SelectItem value="voice">Voice</SelectItem>
                <SelectItem value="manual">Manual</SelectItem>
              </SelectContent>
            </Select>
            <Select value={decisionFilter} onValueChange={(value) => setDecisionFilter(value as PolicyFilterOptions["decision"])}>
              <SelectTrigger className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectValue placeholder="Decision" />
              </SelectTrigger>
              <SelectContent className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectItem value="all">Alle decisions</SelectItem>
                <SelectItem value="blocked">Blocked</SelectItem>
                <SelectItem value="approval_required">Approval required</SelectItem>
                <SelectItem value="allowed">Allowed</SelectItem>
              </SelectContent>
            </Select>
            <Button
              type="button"
              variant="outline"
              onClick={resetFilters}
              disabled={!query && riskFilter === "all" && sourceFilter === "all" && decisionFilter === "all"}
              className="border-slate-800 bg-slate-950 text-slate-300 hover:bg-slate-800"
            >
              <RotateCcw className="w-4 h-4 mr-2" />
              Reset filters
            </Button>
          </div>
          <div className="flex flex-col gap-3 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between">
            <span>
              {visiblePolicies.length} van {policies.length} policyregels zichtbaar
              {query ? ` voor "${query}"` : ""}.
            </span>
            <span className="text-slate-600">Wijzigingen worden direct gevalideerd en in Audit geregistreerd.</span>
          </div>
        </CardContent>
      </Card>

      <Tabs defaultValue="matrix" className="space-y-6">
        <TabsList className="bg-slate-900 border-slate-800">
          <TabsTrigger value="matrix">Matrix</TabsTrigger>
          <TabsTrigger value="simulation">Simulatie</TabsTrigger>
        </TabsList>

        <TabsContent value="matrix" className="space-y-6">
          {emptyState && (
            <Card className="border-amber-500/20 bg-amber-500/5">
              <CardContent className="flex flex-col gap-4 p-5">
                <div className="flex items-start gap-3">
                  <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" />
                  <div>
                    <h3 className="text-sm font-bold text-amber-100">{emptyState.title}</h3>
                    <p className="mt-1 text-sm leading-6 text-amber-100/75">{emptyState.message}</p>
                  </div>
                </div>
                <div className="flex flex-wrap gap-3">
                  {emptyState.actions.map(action => {
                    const isReset = action.href === "/policies";
                    return (
                      <Button
                        key={`${action.label}-${action.href}`}
                        asChild={!isReset}
                        variant={isReset ? "default" : "outline"}
                        className={isReset ? "" : "border-amber-500/20 bg-slate-950/70 text-amber-100 hover:bg-slate-900"}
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
          <div className="bg-slate-900/50 border border-slate-800 rounded-xl overflow-hidden">
            <Table>
              <TableHeader className="bg-slate-950">
                <TableRow className="border-slate-800 hover:bg-transparent">
                  <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Actie / Target</TableHead>
                  <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Voice</TableHead>
                  <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Manual</TableHead>
                  <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Risico</TableHead>
                  <TableHead className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Reden</TableHead>
                  <TableHead className="w-12"><span className="sr-only">Bewerken</span></TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visiblePolicies.map((policy) => (
                  <TableRow key={policy.id} className="border-slate-800 hover:bg-slate-900/50 transition-colors">
                    <TableCell>
                      <div className="flex flex-col">
                        <span className="text-xs font-bold text-slate-200 uppercase tracking-tight">{policy.action}</span>
                        <span className="text-[10px] text-slate-500">{policy.target}</span>
                      </div>
                    </TableCell>
                    <TableCell><PolicyBadge decision={policy.voice} /></TableCell>
                    <TableCell><PolicyBadge decision={policy.manual} /></TableCell>
                    <TableCell><RiskBadge level={policy.risk} /></TableCell>
                    <TableCell className="text-[10px] text-slate-400 italic max-w-xs truncate">{policy.reason}</TableCell>
                    <TableCell>
                      <Button type="button" variant="ghost" size="icon" onClick={() => setEditing({ ...policy })} aria-label={`Bewerk ${policy.action}`} title="Policy bewerken">
                        <Pencil className="h-4 w-4" />
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
                {visiblePolicies.length === 0 && (
                  <TableRow className="border-slate-800 hover:bg-transparent">
                    <TableCell colSpan={6} className="py-10 text-center text-sm text-slate-500">
                      Geen policyregels zichtbaar voor deze selectie.
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </div>
        </TabsContent>

        <TabsContent value="simulation">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
            <Card className="bg-slate-900/50 border-slate-800">
              <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Simulatie Parameters</CardTitle></CardHeader>
              <CardContent className="space-y-6">
                <div className="space-y-2">
                  <label className="text-[10px] font-bold text-slate-500 uppercase">Bron</label>
                    <Select value={simSource} onValueChange={(v: string) => setSimSource(v === 'voice' ? 'voice' : 'manual')}>
                    <SelectTrigger className="bg-slate-950 border-slate-800"><SelectValue /></SelectTrigger>
                    <SelectContent className="bg-slate-900 border-slate-800">
                      <SelectItem value="manual">Manual (Dashboard)</SelectItem>
                      <SelectItem value="voice">Voice (HA rest_command)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <label className="text-[10px] font-bold text-slate-500 uppercase">Actie</label>
                  <Select value={simAction} onValueChange={(v: string) => setSimAction(v as 'restart' | 'delete' | 'redeploy')}>
                    <SelectTrigger className="bg-slate-950 border-slate-800"><SelectValue /></SelectTrigger>
                    <SelectContent className="bg-slate-900 border-slate-800">
                      <SelectItem value="restart">Restart</SelectItem>
                      <SelectItem value="delete">Delete</SelectItem>
                      <SelectItem value="redeploy">Redeploy</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <label className="text-[10px] font-bold text-slate-500 uppercase">Target</label>
                  <Select value={simTarget} onValueChange={setSimTarget}>
                    <SelectTrigger className="bg-slate-950 border-slate-800"><SelectValue /></SelectTrigger>
                    <SelectContent className="bg-slate-900 border-slate-800">
                      <SelectItem value="widefrog">Widefrog</SelectItem>
                      <SelectItem value="authentik">Authentik</SelectItem>
                      <SelectItem value="volume">Volume</SelectItem>
                      <SelectItem value="stack">Stack</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <Button onClick={runSimulation} disabled={isSimulating} className="w-full bg-blue-600 text-white">
                  {isSimulating ? <RefreshCw className="w-4 h-4 mr-2 animate-spin" /> : <Play className="w-4 h-4 mr-2" />}
                  Run Simulatie
                </Button>
              </CardContent>
            </Card>

            <div className="space-y-6">
              {simResult ? (
                <Card className="bg-slate-900/50 border-slate-800 animate-in fade-in slide-in-from-right-4">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Resultaat</CardTitle></CardHeader>
                  <CardContent className="flex flex-col items-center justify-center py-12 text-center">
                    <PolicyBadge decision={simResult.decision} className="scale-150 mb-6" />
                    <p className="text-lg font-bold text-white mb-2">
                      {simResult.decision === 'allowed' ? 'Actie Toegestaan' : simResult.decision === 'blocked' ? 'Actie Geblokkeerd' : 'Goedkeuring Vereist'}
                    </p>
                    <p className="text-sm text-slate-400 italic max-w-xs mb-8">"{simResult.reason}"</p>
                    
                    <div className="w-full p-4 rounded-lg bg-slate-950 border border-slate-800 text-left">
                      <div className="flex items-center gap-2 mb-2">
                        <Info className="w-3 h-3 text-blue-500" />
                        <span className="text-[10px] font-bold text-slate-500 uppercase">Engine Log</span>
                      </div>
                      <p className="text-[10px] font-mono text-slate-400">
                        [POLICY_CHECK] Source: {simSource}<br />
                        [POLICY_CHECK] Action: {simAction}<br />
                        [POLICY_CHECK] Target: {simTarget}<br />
                        [DECISION] Result: {simResult.decision.toUpperCase()}
                      </p>
                    </div>
                  </CardContent>
                </Card>
              ) : (
                <Card className="bg-slate-900/50 border-slate-800 border-dashed flex flex-col items-center justify-center py-20 text-slate-500">
                  <Shield className="w-12 h-12 mb-4 opacity-10" />
                  <p className="text-sm">Selecteer parameters en start de simulatie.</p>
                </Card>
              )}
            </div>
          </div>
        </TabsContent>
      </Tabs>

      <Dialog open={Boolean(editing)} onOpenChange={(open) => { if (!open && !saving) setEditing(null); }}>
        <DialogContent className="border-slate-800 bg-slate-950 text-slate-100 sm:max-w-xl">
          <DialogHeader>
            <DialogTitle>Policy bewerken</DialogTitle>
          </DialogHeader>
          {editing && (() => {
            const protectedRule = editing.risk === "critical" || /(?:delete|remove|prune|format|clear|stop)/i.test(editing.action);
            return <div className="space-y-5">
              <div className="rounded-lg border border-slate-800 bg-slate-900 p-3">
                <p className="font-mono text-sm text-slate-100">{editing.action}</p>
                <p className="mt-1 text-xs text-slate-500">Target: {editing.target}</p>
              </div>
              {protectedRule && <p className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-3 text-xs text-amber-200">Beschermde guardrail: destructive beslissingen blijven voor voice en manual geblokkeerd.</p>}
              <div className="grid gap-4 sm:grid-cols-3">
                {(["voice", "manual"] as const).map(source => <div key={source} className="space-y-2">
                  <label className="text-[10px] font-bold uppercase text-slate-500">{source}</label>
                  <Select value={editing[source]} onValueChange={(value) => setEditing({ ...editing, [source]: value as PolicyDecision })} disabled={protectedRule}>
                    <SelectTrigger className="border-slate-800 bg-slate-900"><SelectValue /></SelectTrigger>
                    <SelectContent className="border-slate-800 bg-slate-950"><SelectItem value="allowed">Allowed</SelectItem><SelectItem value="approval_required">Approval required</SelectItem><SelectItem value="blocked">Blocked</SelectItem></SelectContent>
                  </Select>
                </div>)}
                <div className="space-y-2">
                  <label className="text-[10px] font-bold uppercase text-slate-500">Risk</label>
                  <Select value={editing.risk} onValueChange={(value) => setEditing({ ...editing, risk: value as PolicyRule["risk"] })} disabled={protectedRule}>
                    <SelectTrigger className="border-slate-800 bg-slate-900"><SelectValue /></SelectTrigger>
                    <SelectContent className="border-slate-800 bg-slate-950"><SelectItem value="low">Low</SelectItem><SelectItem value="medium">Medium</SelectItem><SelectItem value="high">High</SelectItem><SelectItem value="critical">Critical</SelectItem></SelectContent>
                  </Select>
                </div>
              </div>
              <div className="space-y-2"><label className="text-[10px] font-bold uppercase text-slate-500">Motivering</label><Textarea value={editing.reason || ""} onChange={(event) => setEditing({ ...editing, reason: event.target.value })} className="min-h-24 border-slate-800 bg-slate-900" /></div>
            </div>;
          })()}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setEditing(null)} disabled={saving}>Annuleren</Button>
            <Button type="button" onClick={savePolicy} disabled={saving || !editing?.reason?.trim()}><Save className="mr-2 h-4 w-4" />{saving ? "Opslaan..." : "Opslaan"}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
};

export default Policies;
