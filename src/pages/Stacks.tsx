import { useEffect, useState } from "react";
import { appopsClient } from "@/api/appopsClient";
import { Stack } from "@/types/appops";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { StatusChip } from "@/components/StatusChip";
import { RiskBadge } from "@/components/RiskBadge";
import { ActionButton } from "@/components/PolicyAction";
import { Layers, RotateCcw, FileText, ShieldAlert, MoreVertical, ChevronRight, History, CheckCircle2, Activity } from "lucide-react";
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { Link } from "react-router-dom";
import { showError, showSuccess } from "@/utils/toast";
import { buildActionResultFeedback } from "@/lib/actionResultStatus";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { formatOperatorError } from "@/lib/operatorError";

const Stacks = () => {
  const [stacks, setStacks] = useState<Stack[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyStackId, setBusyStackId] = useState<string | null>(null);

  useEffect(() => {
    appopsClient.getStacks().then(data => {
      setStacks(data);
      setLoading(false);
    });
  }, []);

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("stacks")} />
      </div>
    );
  }

  const requestRedeployApproval = async (stack: Stack) => {
    if (busyStackId) return;
    setBusyStackId(stack.id);
    try {
      const result = await appopsClient.requestApproval({
        intent: "stack.redeploy",
        target: stack.id,
        source: "manual",
        risk: stack.risk,
        policy: "approval_required",
        reason: "Stack redeploy is approval-only in AppOps V1.",
        plan: [`Request approval to redeploy ${stack.name}`, "Validate compose snapshot", "Redeploy only after approval"],
        postChecks: ["Stack containers are running", "Recent audit entry exists"],
      });
      const feedback = buildActionResultFeedback(result, {
        success: `Redeploy approval aangevraagd voor ${stack.name}.`,
        approval: `Redeploy approval aangevraagd voor ${stack.name}.`,
        failure: `Redeploy approval mislukt voor ${stack.name}.`,
      });
      if (feedback.tone === "error") showError(feedback.message);
      else showSuccess(feedback.message);
    } catch (error) {
      showError(formatOperatorError(error, `Redeploy approval mislukt voor ${stack.name}.`));
    } finally {
      setBusyStackId(null);
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex items-end justify-between">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white">Stacks</h2>
          <p className="text-slate-400 mt-1">Beheer Docker Compose configuraties en groepen.</p>
        </div>
        <Button disabled title="Stack-creatie gebeurt buiten AppOps V1" className="cursor-not-allowed bg-slate-800 text-slate-500">
          <Layers className="w-4 h-4 mr-2" /> Nieuwe Stack
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-6">
        {stacks.map(stack => (
          <Card key={stack.id} className="bg-slate-900/50 border-slate-800 overflow-hidden group">
            <CardContent className="p-0">
              <div className="p-6 flex flex-col md:flex-row md:items-center justify-between gap-6">
                <div className="flex items-center gap-6">
                  <div className="w-14 h-14 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-center text-blue-500">
                    <Layers className="w-7 h-7" />
                  </div>
                  <div>
                    <div className="flex items-center gap-3 mb-1">
                      <h3 className="text-xl font-bold text-slate-100">{stack.name}</h3>
                      <StatusChip status={stack.status} />
                    </div>
                    <p className="text-xs text-slate-500">Apps: {stack.apps.join(', ')} • {stack.containers} containers</p>
                  </div>
                </div>

                <div className="flex items-center gap-8">
                  <div className="text-right hidden sm:block">
                    <p className="text-[10px] font-bold text-slate-500 uppercase tracking-widest mb-1">Risico</p>
                    <RiskBadge level={stack.risk} />
                  </div>
                  <div className="flex gap-2">
                    <ActionButton 
                      decision="approval_required" 
                      risk={stack.risk} 
                      label={busyStackId === stack.id ? "Bezig..." : "Redeploy"} 
                      size="sm"
                      variant="outline"
                      disabled={busyStackId !== null}
                      onRequestApproval={() => requestRedeployApproval(stack)}
                      className="bg-slate-900 border-slate-800"
                    />
                    <Sheet>
                      <SheetTrigger asChild>
                        <Button variant="ghost" size="icon" className="text-slate-500">
                          <FileText className="w-4 h-4" />
                        </Button>
                      </SheetTrigger>
                      <SheetContent className="bg-slate-950 border-l-slate-800 text-slate-200 w-[min(100vw,600px)] sm:max-w-none">
                        <SheetHeader>
                          <SheetTitle className="text-white flex items-center gap-2">
                            <FileText className="w-5 h-5 text-blue-500" /> Compose Snapshot: {stack.name}
                          </SheetTitle>
                        </SheetHeader>
                        <div className="mt-6 space-y-6">
                          <div className="bg-slate-900 rounded-lg p-4 font-mono text-[11px] text-slate-400 h-[400px] overflow-y-auto border border-slate-800">
                            <pre>{stack.composeSnapshot || '# Geen snapshot beschikbaar'}</pre>
                          </div>
                          <div className="space-y-4">
                            <h4 className="text-xs font-bold text-slate-400 uppercase tracking-widest">Pre-Redeploy Checks</h4>
                            <div className="space-y-2">
                              <div className="flex items-center gap-2 text-xs text-emerald-500"><CheckCircle2 className="w-3 h-3" /> Config validatie</div>
                              <div className="flex items-center gap-2 text-xs text-emerald-500"><CheckCircle2 className="w-3 h-3" /> Connector bereikbaar</div>
                              <div className="flex items-center gap-2 text-xs text-slate-500"><Activity className="w-3 h-3" /> Resource check</div>
                            </div>
                          </div>
                        </div>
                      </SheetContent>
                    </Sheet>
                  </div>
                </div>
              </div>
              
              <div className="px-6 py-3 bg-slate-950/50 border-t border-slate-800 flex items-center justify-between">
                <div className="flex items-center gap-4">
                  <span className="text-[10px] text-slate-500 uppercase font-bold">Laatste Redeploy: {stack.lastRedeploy}</span>
                  <span className="text-[10px] text-slate-500 uppercase font-bold">Policy: {stack.updatePolicy}</span>
                </div>
                <div className="flex gap-4">
                  <Button asChild variant="link" className="p-0 h-auto text-[10px] text-blue-500 uppercase font-bold tracking-widest">
                    <Link to="/audit">Bekijk Historie</Link>
                  </Button>
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20 flex items-start gap-4">
        <ShieldAlert className="w-5 h-5 text-amber-500 shrink-0" />
        <div>
          <h4 className="text-sm font-bold text-amber-500 mb-1">Gevoelige Stacks</h4>
          <p className="text-xs text-slate-400 leading-relaxed">
            Redeploy acties voor high-risk stacks (zoals de auth-stack) vereisen handmatige goedkeuring of voice-bevestiging via de operator bridge.
          </p>
        </div>
      </div>
    </div>
  );
};

export default Stacks;
