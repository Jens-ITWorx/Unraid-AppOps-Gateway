import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, CheckCircle2, ClipboardList, ExternalLink, FileSearch, GitPullRequestDraft, Loader2, Play, ShieldAlert, Sparkles, XCircle } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { appopsClient } from "@/api/appopsClient";
import type { AiSecurityFinding, AiSecurityRecommendation, RemediationApprovalProposal, RemediationDryRunResult, RemediationPlan } from "@/types/appops";
import { cn } from "@/lib/utils";
import { canRunRemediationPlanAction } from "@/lib/aiWorkflowActions";
import { buildRemediationFollowupView, type RemediationFollowupKind } from "@/lib/remediationFollowupView";
import { buildRemediationPlannerLoadState } from "@/lib/remediationPlannerLoadState";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { showError, showSuccess } from "@/utils/toast";
import { formatOperatorError } from "@/lib/operatorError";

const severityTone: Record<string, string> = {
  critical: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  high: "border-orange-500/30 bg-orange-500/10 text-orange-300",
  medium: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  low: "border-blue-500/30 bg-blue-500/10 text-blue-300",
  info: "border-slate-500/30 bg-slate-500/10 text-slate-300",
};

const statusTone: Record<string, string> = {
  draft: "text-amber-300",
  reviewed: "text-blue-300",
  approved_for_manual_execution: "text-emerald-300",
  dismissed: "text-slate-500",
  pass: "text-emerald-300",
  warning: "text-amber-300",
  blocked: "text-rose-300",
};

const valuePreview = (value: unknown): string => {
  if (value === null || value === undefined || value === "") return "-";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
};

const Empty = ({ label }: { label: string }) => (
  <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-8 text-center text-sm text-slate-400">{label}</div>
);

type RemediationFollowupState = {
  kind: RemediationFollowupKind;
  planId: string;
  dryRun?: RemediationDryRunResult;
  proposal?: RemediationApprovalProposal;
};

const followupToneClass: Record<string, string> = {
  success: "border-emerald-500/25 bg-emerald-500/10 text-emerald-100",
  warning: "border-amber-500/25 bg-amber-500/10 text-amber-100",
  error: "border-rose-500/25 bg-rose-500/10 text-rose-100",
};

const RemediationFollowupNotice = ({ plan, followup, dryRun, proposal }: {
  plan: RemediationPlan;
  followup: RemediationFollowupState | null;
  dryRun: RemediationDryRunResult | null;
  proposal: RemediationApprovalProposal | null;
}) => {
  if (!followup || followup.planId !== plan.id) return null;

  const view = buildRemediationFollowupView(followup.kind, plan, {
    dryRun: followup.dryRun || dryRun,
    proposal: followup.proposal || proposal,
  });
  const Icon = view.tone === "error" ? XCircle : view.tone === "warning" ? AlertTriangle : CheckCircle2;

  return (
    <Card className={cn("border", followupToneClass[view.tone])}>
      <CardContent className="flex flex-col gap-4 p-4 lg:flex-row lg:items-start lg:justify-between">
        <div className="flex min-w-0 gap-3">
          <Icon className="mt-0.5 h-5 w-5 shrink-0" />
          <div className="min-w-0">
            <p className="text-sm font-semibold">{view.title}</p>
            <p className="mt-1 text-xs opacity-80">{view.description}</p>
            <p className="mt-2 text-[11px] uppercase tracking-wider opacity-70">{view.safetyNote}</p>
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap gap-2">
          {view.links.map((link) => (
            <Button key={`${link.label}-${link.href}`} asChild size="sm" variant="outline" className="border-current/20 bg-slate-950/70 text-current hover:bg-slate-900">
              <Link to={link.href}>{link.label}</Link>
            </Button>
          ))}
        </div>
      </CardContent>
    </Card>
  );
};

const PlanDetail = ({ plan, dryRun, proposal, followup, onDryRun, onReview, onDismiss, onProposal, workingAction }: {
  plan: RemediationPlan;
  dryRun: RemediationDryRunResult | null;
  proposal: RemediationApprovalProposal | null;
  followup: RemediationFollowupState | null;
  onDryRun: (id: string) => void;
  onReview: (id: string) => void;
  onDismiss: (id: string) => void;
  onProposal: (id: string) => void;
  workingAction?: string | null;
}) => {
  const isWorking = Boolean(workingAction?.startsWith(`plan:${plan.id}:`));
  return (
    <div className="space-y-4">
    <Card className="border-slate-800 bg-slate-900/50">
      <CardHeader className="flex flex-col items-start justify-between gap-4 lg:flex-row">
        <div>
          <div className="mb-2 flex flex-wrap items-center gap-2">
            <Badge variant="outline" className={severityTone[plan.severity]}>{plan.severity}</Badge>
            <Badge variant="outline" className="border-slate-700 text-slate-300">{plan.sourceType}</Badge>
            <span className={cn("text-xs font-medium", statusTone[plan.status])}>{plan.status}</span>
          </div>
          <CardTitle className="text-lg text-slate-100">{plan.title}</CardTitle>
          <p className="mt-2 max-w-3xl text-sm text-slate-400">{plan.description}</p>
        </div>
        <div className="flex w-full flex-col gap-2 sm:flex-row sm:flex-wrap lg:w-auto lg:shrink-0 lg:justify-end">
          <Button disabled={isWorking || !canRunRemediationPlanAction(plan.status, "dry_run")} size="sm" className="bg-blue-600 text-white hover:bg-blue-500 disabled:opacity-60" onClick={() => onDryRun(plan.id)}>
            {workingAction === `plan:${plan.id}:dry_run` ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Play className="mr-2 h-4 w-4" />} Dry Run
          </Button>
          <Button disabled={isWorking || !canRunRemediationPlanAction(plan.status, "review")} size="sm" variant="outline" className="border-slate-700 bg-slate-900 text-slate-200 disabled:opacity-60" onClick={() => onReview(plan.id)}>
            {workingAction === `plan:${plan.id}:review` && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Review
          </Button>
          <Button disabled={isWorking || !canRunRemediationPlanAction(plan.status, "proposal")} size="sm" variant="outline" className="border-slate-700 bg-slate-900 text-slate-200 disabled:opacity-60" onClick={() => onProposal(plan.id)}>
            {workingAction === `plan:${plan.id}:proposal` ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <GitPullRequestDraft className="mr-2 h-4 w-4" />} Proposal
          </Button>
          <Button disabled={isWorking || !canRunRemediationPlanAction(plan.status, "dismiss")} size="sm" variant="ghost" className="text-slate-400 disabled:opacity-60" onClick={() => onDismiss(plan.id)}>
            {workingAction === `plan:${plan.id}:dismiss` && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Dismiss
          </Button>
        </div>
      </CardHeader>
      <CardContent className="grid gap-4 lg:grid-cols-3">
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
          <p className="mb-2 text-[10px] font-bold uppercase tracking-wider text-slate-500">Risk assessment</p>
          <p className="text-sm text-slate-300">{plan.riskAssessment}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
          <p className="mb-2 text-[10px] font-bold uppercase tracking-wider text-slate-500">Estimated impact</p>
          <p className="text-sm text-slate-300">{plan.estimatedImpact}</p>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
          <p className="mb-2 text-[10px] font-bold uppercase tracking-wider text-slate-500">Rollback notes</p>
          <p className="text-sm text-slate-300">{plan.rollbackNotes}</p>
        </div>
      </CardContent>
    </Card>

    <RemediationFollowupNotice plan={plan} followup={followup} dryRun={dryRun} proposal={proposal} />

    <div className="grid gap-4 xl:grid-cols-[1fr_420px]">
      <Card className="border-slate-800 bg-slate-900/50">
        <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Remediation steps</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          {plan.steps.map((step, index) => (
            <div key={step.id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <p className="text-sm font-semibold text-slate-100">{index + 1}. {step.label}</p>
                  <p className="mt-1 text-xs text-slate-400">{step.description}</p>
                  <p className="mt-2 text-[11px] text-slate-500">Policy: {step.policyDecision} · Risk: {step.risk} · canExecute: {String(step.canExecute)}</p>
                </div>
                {step.href && (
                  <Button asChild size="icon" variant="ghost" className="h-8 w-8 text-slate-400 hover:text-slate-100">
                    <Link to={step.href}><ExternalLink className="h-4 w-4" /></Link>
                  </Button>
                )}
              </div>
            </div>
          ))}
        </CardContent>
      </Card>

      <div className="space-y-4">
        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Prerequisites</CardTitle></CardHeader>
          <CardContent className="space-y-2">
            {plan.prerequisites.map(item => <div key={item} className="text-sm text-slate-300"><CheckCircle2 className="mr-2 inline h-4 w-4 text-blue-300" />{item}</div>)}
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Blocked actions</CardTitle></CardHeader>
          <CardContent className="space-y-2">
            {plan.blockedActions.length === 0 && <p className="text-sm text-slate-500">Geen blocked actions in dit plan.</p>}
            {plan.blockedActions.map(step => <div key={step.id} className="rounded-md border border-rose-500/20 bg-rose-500/5 p-3 text-xs text-rose-200">{step.label}<span className="block text-rose-300/70">{step.actionId}</span></div>)}
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Verification checks</CardTitle></CardHeader>
          <CardContent className="space-y-2">
            {plan.verificationChecks.map(check => <div key={check.label} className="rounded-md border border-slate-800 bg-slate-950 p-3 text-xs text-slate-300">{check.label}<span className="block text-slate-500">{check.endpoint} · {check.expectedResult}</span></div>)}
          </CardContent>
        </Card>
      </div>
    </div>

    {dryRun && (
      <Card className="border-slate-800 bg-slate-900/50">
        <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Dry Run Result</CardTitle></CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <Badge variant="outline" className={cn("border-slate-700", statusTone[dryRun.status])}>{dryRun.status}</Badge>
            <span className="text-sm text-slate-400">executed: {String(dryRun.executed)}</span>
          </div>
          <Table>
            <TableHeader>
              <TableRow className="border-slate-800">
                <TableHead className="text-slate-500">Step</TableHead>
                <TableHead className="text-slate-500">Policy</TableHead>
                <TableHead className="text-slate-500">Status</TableHead>
                <TableHead className="text-slate-500">Reason</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {dryRun.stepResults.map(step => (
                <TableRow key={step.stepId} className="border-slate-800">
                  <TableCell className="text-slate-200">{step.label}</TableCell>
                  <TableCell className="text-slate-400">{step.policyDecision}</TableCell>
                  <TableCell className={statusTone[step.status]}>{step.status}</TableCell>
                  <TableCell className="text-xs text-slate-500">{step.reason}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    )}

    </div>
  );
};

const AiRemediationPlanner = () => {
  const [plans, setPlans] = useState<RemediationPlan[]>([]);
  const [findings, setFindings] = useState<AiSecurityFinding[]>([]);
  const [recommendations, setRecommendations] = useState<AiSecurityRecommendation[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [dryRun, setDryRun] = useState<RemediationDryRunResult | null>(null);
  const [proposal, setProposal] = useState<RemediationApprovalProposal | null>(null);
  const [followup, setFollowup] = useState<RemediationFollowupState | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [workingAction, setWorkingAction] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [planResult, findingResult, recommendationResult] = await Promise.allSettled([
        appopsClient.getRemediationPlans(),
        appopsClient.getAiSecurityFindings("all"),
        appopsClient.getAiSecurityRecommendations(),
      ]);
      const nextState = buildRemediationPlannerLoadState({
        currentSelectedId: null,
        planResult,
        findingResult,
        recommendationResult,
      });
      setPlans(nextState.plans);
      setFindings(nextState.findings);
      setRecommendations(nextState.recommendations);
      setSelectedId(nextState.selectedId);
      setLoadError(nextState.errorMessage);
      if (nextState.errorMessage) showError(nextState.errorMessage);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const selected = plans.find(plan => plan.id === selectedId) || plans[0] || null;
  const highCritical = plans.filter(plan => plan.severity === "high" || plan.severity === "critical").length;
  const reviewed = plans.filter(plan => plan.status === "reviewed").length;
  const dismissed = plans.filter(plan => plan.status === "dismissed").length;

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("ai_remediation")} />
      </div>
    );
  }

  const generateAll = async () => {
    setWorkingAction("plans:generate");
    try {
      const payload = await appopsClient.generateRemediationPlans();
      setPlans(payload.plans);
      setSelectedId(payload.plans[0]?.id || null);
      setDryRun(null);
      setProposal(null);
      setFollowup(null);
      showSuccess("Remediation plans vernieuwd.");
    } catch (error) {
      showError(formatOperatorError(error, "Plans genereren mislukt."));
    } finally {
      setWorkingAction(null);
    }
  };

  const addPlan = (plan: RemediationPlan) => {
    setPlans(items => [plan, ...items.filter(item => item.id !== plan.id)]);
    setSelectedId(plan.id);
    setDryRun(null);
    setProposal(null);
    setFollowup(null);
  };

  const reviewPlan = async (id: string) => {
    setWorkingAction(`plan:${id}:review`);
    try {
      const result = await appopsClient.reviewRemediationPlan(id);
      if (result.plan) setPlans(items => items.map(item => item.id === id ? result.plan as RemediationPlan : item));
      setFollowup({ kind: "review", planId: id });
      showSuccess("Plan reviewed.");
    } catch (error) {
      showError(formatOperatorError(error, "Plan review mislukt."));
    } finally {
      setWorkingAction(null);
    }
  };

  const dismissPlan = async (id: string) => {
    setWorkingAction(`plan:${id}:dismiss`);
    try {
      const result = await appopsClient.dismissRemediationPlan(id);
      if (result.plan) setPlans(items => items.map(item => item.id === id ? result.plan as RemediationPlan : item));
      setFollowup({ kind: "dismiss", planId: id });
      showSuccess("Plan dismissed.");
    } catch (error) {
      showError(formatOperatorError(error, "Plan dismiss mislukt."));
    } finally {
      setWorkingAction(null);
    }
  };

  const runDry = async (id: string) => {
    setWorkingAction(`plan:${id}:dry_run`);
    try {
      setProposal(null);
      const result = await appopsClient.dryRunRemediationPlan(id);
      setDryRun(result);
      setFollowup({ kind: "dry_run", planId: id, dryRun: result });
      showSuccess("Dry-run uitgevoerd.");
    } catch (error) {
      showError(formatOperatorError(error, "Dry-run mislukt."));
    } finally {
      setWorkingAction(null);
    }
  };

  const createProposal = async (id: string) => {
    setWorkingAction(`plan:${id}:proposal`);
    try {
      const result = await appopsClient.createRemediationApprovalProposal(id);
      setProposal(result);
      setFollowup({ kind: "proposal", planId: id, proposal: result });
      showSuccess("Approval proposal aangemaakt.");
    } catch (error) {
      showError(formatOperatorError(error, "Approval proposal mislukt."));
    } finally {
      setWorkingAction(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white">AI Remediation Planner</h2>
          <p className="mt-1 text-slate-400">V1 maakt alleen plannen, dry-runs en approval proposals. Er wordt niets automatisch uitgevoerd.</p>
        </div>
        <div className="flex w-full flex-col gap-2 sm:flex-row sm:flex-wrap lg:w-auto lg:justify-end">
          <Button asChild variant="outline" className="border-slate-800 bg-slate-900 text-slate-200">
            <Link to="/ai/security-reviewer"><FileSearch className="mr-2 h-4 w-4" /> Security Reviewer</Link>
          </Button>
          <Button onClick={generateAll} disabled={workingAction !== null} className="bg-blue-600 text-white hover:bg-blue-500 disabled:opacity-60">
            {workingAction === "plans:generate" ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Sparkles className="mr-2 h-4 w-4" />} Generate Plans
          </Button>
        </div>
      </div>

      <Card className="border-amber-500/20 bg-amber-500/5">
        <CardContent className="flex items-start gap-3 p-4">
          <ShieldAlert className="mt-1 h-5 w-5 text-amber-300" />
          <div>
            <p className="text-sm font-semibold text-amber-100">Muterende stappen blijven via bestaande policy/approval/action flow lopen.</p>
            <p className="text-xs text-amber-200/70">Deze planner zet `executable=false`, dry-runs voeren niets uit en approval proposals zijn drafts zonder pending approval aan te maken.</p>
          </div>
        </CardContent>
      </Card>

      {loadError && (
        <Card className="border-amber-500/25 bg-amber-500/10">
          <CardContent className="flex items-start gap-3 p-4">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" />
            <div>
              <p className="text-sm font-semibold text-amber-100">Planner context deels beschikbaar</p>
              <p className="mt-1 text-xs text-amber-100/75">{loadError}</p>
            </div>
          </CardContent>
        </Card>
      )}

      <div className="grid gap-4 md:grid-cols-5">
        {[
          { label: "Total plans", value: plans.length, icon: ClipboardList },
          { label: "Open", value: plans.filter(plan => plan.status === "draft").length, icon: AlertTriangle },
          { label: "High/Critical", value: highCritical, icon: ShieldAlert },
          { label: "Reviewed", value: reviewed, icon: CheckCircle2 },
          { label: "Dismissed", value: dismissed, icon: XCircle },
        ].map(item => (
          <Card key={item.label} className="border-slate-800 bg-slate-900/50">
            <CardContent className="p-5">
              <div className="mb-3 flex items-center justify-between">
                <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">{item.label}</p>
                <item.icon className="h-4 w-4 text-blue-300" />
              </div>
              <p className="text-3xl font-black text-white">{item.value}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      <Tabs defaultValue="plans" className="space-y-4">
        <TabsList className="bg-slate-950">
          <TabsTrigger value="plans">Plans</TabsTrigger>
          <TabsTrigger value="findings">From Findings</TabsTrigger>
          <TabsTrigger value="recommendations">From Recommendations</TabsTrigger>
        </TabsList>

        <TabsContent value="plans">
          <div className="grid gap-4 xl:grid-cols-[420px_1fr]">
            <Card className="border-slate-800 bg-slate-900/50">
              <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Plans</CardTitle></CardHeader>
              <CardContent className="space-y-2">
                {plans.length === 0 && <Empty label="Geen plannen beschikbaar." />}
                {plans.map(plan => (
                  <button
                    key={plan.id}
                    type="button"
                    onClick={() => { setSelectedId(plan.id); setDryRun(null); setProposal(null); setFollowup(null); }}
                    className={cn("w-full rounded-lg border p-4 text-left transition-colors", selected?.id === plan.id ? "border-blue-500/40 bg-blue-500/10" : "border-slate-800 bg-slate-950/60 hover:border-slate-700")}
                  >
                    <div className="mb-2 flex items-center gap-2">
                      <Badge variant="outline" className={severityTone[plan.severity]}>{plan.severity}</Badge>
                      <span className={cn("text-xs", statusTone[plan.status])}>{plan.status}</span>
                    </div>
                    <p className="text-sm font-semibold text-slate-100">{plan.title}</p>
                    <p className="mt-1 line-clamp-2 text-xs text-slate-500">{plan.affectedResources.join(", ")}</p>
                  </button>
                ))}
              </CardContent>
            </Card>
            {selected ? (
              <PlanDetail plan={selected} dryRun={dryRun} proposal={proposal} followup={followup} onDryRun={runDry} onReview={reviewPlan} onDismiss={dismissPlan} onProposal={createProposal} workingAction={workingAction} />
            ) : (
              <Empty label="Selecteer een plan." />
            )}
          </div>
        </TabsContent>

        <TabsContent value="findings">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Generate from Security Findings</CardTitle></CardHeader>
            <CardContent className="space-y-3">
              {findings.map(finding => (
                <div key={finding.id} className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4 md:flex-row md:items-center md:justify-between">
                  <div>
                    <p className="text-sm font-semibold text-slate-100">{finding.title}</p>
                    <p className="text-xs text-slate-500">{finding.id} · {finding.affectedResources.join(", ")}</p>
                  </div>
                  <Button
                    disabled={workingAction !== null}
                    variant="outline"
                    className="border-slate-700 bg-slate-900 text-slate-200 disabled:opacity-60"
                    onClick={async () => {
                      setWorkingAction(`finding:${finding.id}:plan`);
                      try {
                        addPlan(await appopsClient.generateRemediationFromFinding(finding.id));
                        showSuccess("Remediation plan aangemaakt.");
                      } catch (error) {
                        showError(formatOperatorError(error, "Plan aanmaken mislukt."));
                      } finally {
                        setWorkingAction(null);
                      }
                    }}
                  >
                    {workingAction === `finding:${finding.id}:plan` && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Create plan
                  </Button>
                </div>
              ))}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="recommendations">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Generate from Recommendations</CardTitle></CardHeader>
            <CardContent className="space-y-3">
              {recommendations.map(recommendation => (
                <div key={recommendation.id} className="flex flex-col gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4 md:flex-row md:items-center md:justify-between">
                  <div>
                    <p className="text-sm font-semibold text-slate-100">{recommendation.title}</p>
                    <p className="text-xs text-slate-500">{valuePreview(recommendation.suggestedAction)}</p>
                  </div>
                  <Button
                    disabled={workingAction !== null}
                    variant="outline"
                    className="border-slate-700 bg-slate-900 text-slate-200 disabled:opacity-60"
                    onClick={async () => {
                      setWorkingAction(`recommendation:${recommendation.id}:plan`);
                      try {
                        addPlan(await appopsClient.generateRemediationFromRecommendation(recommendation.id));
                        showSuccess("Remediation plan aangemaakt.");
                      } catch (error) {
                        showError(formatOperatorError(error, "Plan aanmaken mislukt."));
                      } finally {
                        setWorkingAction(null);
                      }
                    }}
                  >
                    {workingAction === `recommendation:${recommendation.id}:plan` && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Create plan
                  </Button>
                </div>
              ))}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
};

export default AiRemediationPlanner;
