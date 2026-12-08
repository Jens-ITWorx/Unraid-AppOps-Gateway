import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { appopsClient } from "@/api/appopsClient";
import { ActionRegistryItem, ApprovalRequest } from "@/types/appops";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { Shield, Clock, User, Check, X, AlertTriangle, ListChecks, History, Play, Archive } from "lucide-react";
import { RiskBadge } from "@/components/RiskBadge";
import { showSuccess, showError } from "@/utils/toast";
import { cn } from "@/lib/utils";
import { ActionResult } from "@/types/appops";
import { buildApprovalEmptyState, buildApprovalFollowupView, filterApprovals } from "@/lib/approvalFollowupView";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import type { ApprovalStatus } from "@/types/appops";
import { formatOperatorError } from "@/lib/operatorError";
import { usePermission } from "@/hooks/useUserSession";

const Approvals = () => {
  const canManageApprovals = usePermission("approvals.manage");
  const canExecuteActions = usePermission("actions.execute");
  const [searchParams, setSearchParams] = useSearchParams();
  const query = (searchParams.get('query') || '').trim();
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [decisions, setDecisions] = useState<Record<string, { status: ApprovalStatus; auditId?: string; jobId?: string }>>({});
  const [busyApprovalId, setBusyApprovalId] = useState<string | null>(null);
  const [cleanupBusy, setCleanupBusy] = useState(false);
  const [actions, setActions] = useState<Record<string, ActionRegistryItem>>({});
  const loadIdRef = useRef(0);

  const loadApprovals = useCallback(async () => {
    const loadId = ++loadIdRef.current;
    setLoading(true);
    setLoadError(null);
    try {
      const [approvalResult, registryResult] = await Promise.allSettled([
        appopsClient.getApprovals(),
        appopsClient.getActionRegistry(),
      ]);
      if (loadId !== loadIdRef.current) return;
      if (approvalResult.status === "rejected") throw approvalResult.reason;
      setApprovals(approvalResult.value);
      if (registryResult.status === "fulfilled") {
        setActions(Object.fromEntries(registryResult.value.items.map(item => [item.id, item])));
      }
    } catch (error) {
      if (loadId !== loadIdRef.current) return;
      const message = formatOperatorError(error, "Approvals laden mislukt.");
      setLoadError(message);
      showError(message);
      setApprovals([]);
    } finally {
      if (loadId === loadIdRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadApprovals();
    return () => {
      loadIdRef.current += 1;
    };
  }, [loadApprovals]);

  const handleAction = async (id: string, status: 'approved' | 'rejected') => {
    setBusyApprovalId(id);
    try {
      const result: ActionResult = await appopsClient.updateApprovalStatus(id, status);
      if (result.success || result.result === 'success') {
        showSuccess(result.message);
        setDecisions(prev => ({ ...prev, [id]: { status, auditId: result.auditId, jobId: result.jobId } }));
        return;
      }
      showError(result.message);
    } catch (error) {
      showError(formatOperatorError(error, "Approval beslissing mislukt."));
    } finally {
      setBusyApprovalId(null);
    }
  };

  const handleExecute = async (id: string) => {
    setBusyApprovalId(id);
    try {
      const result = await appopsClient.executeApproval(id);
      if (result.success) {
        showSuccess(result.message);
        setDecisions(prev => ({ ...prev, [id]: { status: 'executed', auditId: result.auditId, jobId: result.jobId } }));
        return;
      }
      showError(result.message);
    } catch (error) {
      showError(formatOperatorError(error, "Goedgekeurde actie uitvoeren mislukt."));
    } finally {
      setBusyApprovalId(null);
    }
  };

  const handleCleanup = async () => {
    setCleanupBusy(true);
    try {
      const result = await appopsClient.cleanupExpiredApprovals();
      if (result.success || result.result === 'success') {
        showSuccess(result.message);
        await loadApprovals();
        return;
      }
      showError(result.message);
    } catch (error) {
      showError(formatOperatorError(error, "Verlopen approvals opruimen mislukt."));
    } finally {
      setCleanupBusy(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="app-page-header">
          <div>
            <p className="app-kicker mb-2 text-blue-400">Human decision queue</p>
            <h2>Approvals</h2>
            <p className="mt-1 text-sm text-slate-400">Gevoelige acties die wachten op menselijke validatie.</p>
          </div>
        </div>
        <RouteLoadingCard state={buildRouteLoadingState("approvals")} />
      </div>
    );
  }

  if (loadError) {
    return (
      <div className="space-y-6">
        <div className="app-page-header">
          <div>
            <p className="app-kicker mb-2 text-blue-400">Human decision queue</p>
            <h2>Approvals</h2>
            <p className="mt-1 text-sm text-slate-400">Gevoelige acties die wachten op menselijke validatie.</p>
          </div>
        </div>
        <div className="signal-rail rounded-md border border-rose-500/30 bg-rose-500/5 p-5 pl-6">
          <p className="font-display text-base font-semibold text-rose-100">Approvalqueue niet beschikbaar</p>
          <p className="mt-1 text-sm text-rose-100/75">{loadError}</p>
          <Button type="button" variant="outline" className="mt-4 border-rose-500/30" onClick={() => void loadApprovals()}>
            Opnieuw laden
          </Button>
        </div>
      </div>
    );
  }

  const visibleApprovals = filterApprovals(approvals, query);
  const expiredCount = approvals.filter(approval => approval.status === 'expired').length;
  const emptyState = visibleApprovals.length === 0
    ? buildApprovalEmptyState({ totalApprovals: approvals.length, visibleApprovals: visibleApprovals.length, query })
    : null;

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Human decision queue</p>
          <h2>Approvals</h2>
          <p className="mt-1 text-sm text-slate-400">Gevoelige acties die wachten op menselijke validatie.</p>
        </div>
        {expiredCount > 0 && (
          <Button
            type="button"
            variant="outline"
            onClick={() => void handleCleanup()}
            disabled={!canManageApprovals || cleanupBusy}
            className="border-slate-700 bg-slate-950 text-slate-200"
          >
            <Archive className="mr-2 h-4 w-4" />
            {cleanupBusy ? "Opruimen..." : `Ruim ${expiredCount} verlopen op`}
          </Button>
        )}
      </div>

      {query && (
        <div className="flex flex-col gap-3 rounded-lg border border-blue-500/20 bg-blue-500/5 p-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <p className="text-sm font-bold text-blue-100">Gefilterd op handoff</p>
            <p className="mt-1 text-xs text-blue-200/70">{visibleApprovals.length} approval(s) gevonden voor `{query}`.</p>
          </div>
          <Button type="button" variant="outline" size="sm" onClick={() => setSearchParams({})} className="border-blue-500/20 bg-slate-950 text-blue-200 hover:bg-blue-500/10">
            Toon alles
          </Button>
        </div>
      )}

      {emptyState ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 px-6 py-16">
          <div className="mx-auto flex max-w-2xl flex-col items-center text-center">
            <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-slate-800 bg-slate-950 text-amber-400">
              {query ? <AlertTriangle className="h-5 w-5" /> : <Shield className="h-5 w-5" />}
            </div>
            <p className="text-base font-bold text-slate-100">{emptyState.title}</p>
            <p className="mt-2 text-sm leading-6 text-slate-400">{emptyState.message}</p>
            <div className="mt-5 flex flex-wrap justify-center gap-2">
              {emptyState.actions.map(action => (
                <Button key={action.href} asChild variant="outline" size="sm" className="border-slate-800 bg-slate-950 text-slate-200">
                  <Link
                    to={action.href}
                    onClick={() => {
                      if (action.href === "/approvals") {
                        setSearchParams({});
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
          {visibleApprovals.map(appr => {
            const action = actions[appr.action];
            const decision = decisions[appr.id];
            const currentStatus: ApprovalStatus = decision?.status || appr.status || 'pending';
            const followup = buildApprovalFollowupView({
              ...appr,
              status: currentStatus,
              auditId: decision?.auditId || appr.auditId,
              jobId: decision?.jobId || appr.jobId,
            });
            const displayStatus = followup.status;
            return (
              <Card key={appr.id} className={cn(
                "bg-slate-900/50 border-slate-800 transition-all",
                (displayStatus === 'approved' || displayStatus === 'executed') && "border-emerald-500/30 bg-emerald-500/5",
                (displayStatus === 'rejected' || displayStatus === 'expired') && "border-rose-500/30 bg-rose-500/5"
              )}>
                <CardContent className="p-6">
                  <div className="flex items-start justify-between mb-6">
                    <div className="flex gap-4">
                      <div className={cn(
                        "w-12 h-12 rounded-xl flex items-center justify-center",
                        displayStatus === 'approved' || displayStatus === 'executed' ? "bg-emerald-500/10 text-emerald-500" : 
                        displayStatus === 'rejected' || displayStatus === 'expired' ? "bg-rose-500/10 text-rose-500" : "bg-amber-500/10 text-amber-500"
                      )}>
                        <Shield className="w-6 h-6" />
                      </div>
                      <div>
                        <h3 className="text-xl font-bold text-white">{action?.label || appr.action}</h3>
                        <p className="mt-1 font-mono text-[10px] text-slate-500">{appr.action} / {appr.target}</p>
                        <div className="flex items-center gap-4 mt-1 text-xs text-slate-500">
                          <span className="flex items-center gap-1"><User className="w-3 h-3" /> {appr.requester}</span>
                          <span className="flex items-center gap-1"><Clock className="w-3 h-3" /> {followup.expiryLabel}</span>
                        </div>
                      </div>
                    </div>
                    <div className="flex flex-col items-end gap-2">
                      <RiskBadge level={appr.risk} />
                      {displayStatus !== 'pending' && (
                        <span className={cn(
                          "text-[10px] font-bold uppercase tracking-widest",
                          displayStatus === 'approved' || displayStatus === 'executed' ? "text-emerald-500" : "text-rose-500"
                        )}>
                          {followup.statusLabel}
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mb-8">
                    <div className="bg-slate-950 rounded-lg p-4 border border-slate-800">
                      <p className="text-[10px] font-bold text-slate-500 uppercase tracking-widest mb-2">Waarvoor wordt toestemming gevraagd?</p>
                      <p className="text-sm text-slate-300">{appr.context || action?.policyReason}</p>
                      <p className="mt-3 text-[10px] uppercase text-slate-500">Bron: {appr.source} / target: {appr.target} / capability: {action?.capability || "operator"}</p>
                    </div>
                    <div className="bg-slate-950 rounded-lg p-4 border border-slate-800">
                      <p className="text-[10px] font-bold text-blue-500 uppercase tracking-widest mb-2 flex items-center gap-1">
                        <ListChecks className="w-3 h-3" /> Execution Plan
                      </p>
                      <div className="space-y-1">
                        {appr.plan?.map((step, idx) => (
                          <p key={idx} className="text-xs text-slate-400">- {step}</p>
                        ))}
                        {!appr.plan?.length && <p className="text-xs text-slate-500">Geen uitvoeringsstappen opgeslagen; voer niet uit zonder extra controle.</p>}
                      </div>
                    </div>
                  </div>

                  <div className="mb-4 rounded-lg border border-slate-800 bg-slate-950 p-4">
                    <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                      <div>
                        <p className="text-[10px] font-bold uppercase tracking-widest text-slate-500">Follow-up</p>
                        <p className="mt-1 text-xs text-slate-300">{followup.executionCopy}</p>
                        {(followup.auditReference || followup.jobReference) && (
                          <p className="mt-2 text-[10px] font-mono text-slate-500">
                            {followup.auditReference && `Audit: ${followup.auditReference}`}
                            {followup.auditReference && followup.jobReference && " · "}
                            {followup.jobReference && `Job: ${followup.jobReference}`}
                          </p>
                        )}
                      </div>
                      <div className="flex flex-wrap gap-2">
                        {followup.links.map(link => (
                          <Button key={`${appr.id}-${link.href}`} asChild variant="outline" size="sm" className="border-slate-800 bg-slate-900 text-[10px] font-bold uppercase text-blue-300">
                            <Link to={link.href}>{link.label}</Link>
                          </Button>
                        ))}
                      </div>
                    </div>
                  </div>

                  {followup.canDecide ? (
                    <div className="flex gap-3">
                      <Button onClick={() => handleAction(appr.id, 'approved')} disabled={!canManageApprovals || busyApprovalId === appr.id} className="flex-1 bg-emerald-600 hover:bg-emerald-500 text-white disabled:opacity-60">
                        <Check className="w-4 h-4 mr-2" /> {busyApprovalId === appr.id ? "Verwerken..." : "Goedkeuren"}
                      </Button>
                      <Button onClick={() => handleAction(appr.id, 'rejected')} disabled={!canManageApprovals || busyApprovalId === appr.id} variant="outline" className="flex-1 bg-slate-900 border-slate-800 text-rose-500 hover:bg-rose-500/10 disabled:opacity-60">
                        <X className="w-4 h-4 mr-2" /> Afwijzen
                      </Button>
                    </div>
                  ) : displayStatus === 'approved' && appr.executionSupported ? (
                    <div className="flex flex-col gap-3 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-4 sm:flex-row sm:items-center sm:justify-between">
                      <div>
                        <p className="text-sm font-bold text-emerald-100">Goedgekeurd en klaar voor uitvoering</p>
                        <p className="mt-1 text-xs text-emerald-100/70">Dit start nu pas de echte connectorjob en schrijft job- en auditresultaat.</p>
                      </div>
                      <Button onClick={() => handleExecute(appr.id)} disabled={!canManageApprovals || !canExecuteActions || busyApprovalId === appr.id} className="bg-emerald-600 text-white hover:bg-emerald-500">
                        <Play className="mr-2 h-4 w-4" /> {busyApprovalId === appr.id ? "Uitvoeren..." : "Voer goedgekeurde actie uit"}
                      </Button>
                    </div>
                  ) : (
                    <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between">
                      <div className="flex items-center gap-3 text-xs text-slate-500">
                        <History className="w-4 h-4" />
                        <span>{displayStatus === 'approved' && !appr.executionSupported ? (appr.executionReason || "Goedgekeurd, maar nog geen veilige executor beschikbaar.") : "Beslissing verwerkt. Gebruik de follow-up links voor audit- en jobstatus."}</span>
                      </div>
                      <Button asChild variant="ghost" size="sm" className="text-[10px] uppercase font-bold text-blue-500">
                        <Link to={followup.links[0]?.href || "/audit"}>Bekijk Audit</Link>
                      </Button>
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
};

export default Approvals;
