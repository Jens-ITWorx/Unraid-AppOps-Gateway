import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { AlertTriangle, CheckCircle2, ClipboardList, Clock, ExternalLink, Eye, FileSearch, Info, Loader2, LockKeyhole, Network, Play, RefreshCw, ShieldAlert, ShieldCheck, SlidersHorizontal } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { appopsClient } from "@/api/appopsClient";
import type { AiSecurityFinding, AiSecurityRecommendation, AiSecurityReviewResult, AiSecurityScope, AiSecuritySeverity, AiSecuritySummary } from "@/types/appops";
import { cn } from "@/lib/utils";
import { canRunFindingAction, canRunRecommendationAction } from "@/lib/aiWorkflowActions";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { showError, showSuccess } from "@/utils/toast";
import { formatOperatorError } from "@/lib/operatorError";

const scopeTabs: Array<{ value: AiSecurityScope; label: string }> = [
  { value: "all", label: "Overview" },
  { value: "exposure", label: "Exposure" },
  { value: "auth", label: "Auth" },
  { value: "secrets", label: "Secrets" },
  { value: "policies", label: "Policies" },
  { value: "connectors", label: "Connectors" },
  { value: "audit", label: "Audit" },
  { value: "unraid", label: "Unraid" },
  { value: "media", label: "Media" },
];

const severityClass: Record<AiSecuritySeverity, string> = {
  critical: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  high: "border-orange-500/30 bg-orange-500/10 text-orange-300",
  medium: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  low: "border-blue-500/30 bg-blue-500/10 text-blue-300",
  info: "border-slate-500/30 bg-slate-500/10 text-slate-300",
};

const statusTone: Record<string, string> = {
  healthy: "text-emerald-300",
  warning: "text-amber-300",
  critical: "text-rose-300",
  partial: "text-blue-300",
  open: "text-amber-300",
  acknowledged: "text-blue-300",
  dismissed: "text-slate-400",
  accepted: "text-emerald-300",
  snoozed: "text-blue-300",
};

const missingFieldMap: Record<string, string[]> = {
  npm: ["NPM_URL", "NPM_IDENTITY", "NPM_SECRET"],
  authentik: ["AUTHENTIK_URL", "AUTHENTIK_TOKEN"],
  unraid: ["UNRAID_URL", "UNRAID_API_KEY"],
};

const coverageLabel = (category: string) => (
  category === "coverage" || category === "connector_config" ? "Coverage incomplete" : category
);

const valuePreview = (value: unknown): string => {
  if (value === null || value === undefined || value === "") return "-";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
};

const EmptyState = ({ label }: { label: string }) => (
  <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-8 text-center text-sm text-slate-400">{label}</div>
);

const FindingCard = ({ finding, onAcknowledge, onDismiss, onCreatePlan, workingAction }: {
  finding: AiSecurityFinding;
  onAcknowledge: (id: string) => void;
  onDismiss: (id: string) => void;
  onCreatePlan: (id: string) => void;
  workingAction?: string | null;
}) => {
  const planKey = `finding:${finding.id}:plan`;
  const acknowledgeKey = `finding:${finding.id}:acknowledge`;
  const dismissKey = `finding:${finding.id}:dismiss`;
  const isWorking = Boolean(workingAction?.startsWith(`finding:${finding.id}:`));
  return (
    <div className="min-w-0 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
      <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
      <div className="min-w-0 space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className={severityClass[finding.severity]}>{finding.severity}</Badge>
          <Badge variant="outline" className="border-slate-700 text-slate-300">{coverageLabel(finding.category)}</Badge>
          <span className={cn("text-xs font-medium", statusTone[finding.status] || "text-slate-400")}>{finding.status}</span>
        </div>
        <div>
          <h3 className="text-sm font-semibold text-slate-100">{finding.title}</h3>
          <p className="mt-1 max-w-3xl text-sm text-slate-400">{finding.description}</p>
        </div>
        <p className="text-xs text-slate-500">{finding.riskReason}</p>
      </div>
      <div className="flex w-full flex-col gap-2 sm:flex-row sm:flex-wrap lg:w-auto lg:shrink-0 lg:justify-end">
        <Button disabled={isWorking || !canRunFindingAction(finding.status, "plan")} size="sm" variant="outline" className="border-blue-500/30 bg-blue-500/10 text-blue-100 disabled:opacity-60" onClick={() => onCreatePlan(finding.id)}>
          {workingAction === planKey ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <ClipboardList className="mr-2 h-4 w-4" />} Create plan
        </Button>
        <Button disabled={isWorking || !canRunFindingAction(finding.status, "acknowledge")} size="sm" variant="outline" className="border-slate-700 bg-slate-900 text-slate-200 disabled:opacity-60" onClick={() => onAcknowledge(finding.id)}>
          {workingAction === acknowledgeKey ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Eye className="mr-2 h-4 w-4" />} Acknowledge
        </Button>
        <Button disabled={isWorking || !canRunFindingAction(finding.status, "dismiss")} size="sm" variant="ghost" className="text-slate-400 hover:text-slate-100 disabled:opacity-60" onClick={() => onDismiss(finding.id)}>
          {workingAction === dismissKey && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
          Dismiss
        </Button>
      </div>
    </div>

    <div className="mt-4 grid gap-4 lg:grid-cols-2">
      <div>
        <p className="mb-2 text-[10px] font-bold uppercase tracking-wider text-slate-500">Evidence</p>
        <div className="space-y-2">
          {finding.evidence.map((item, index) => (
            <div key={`${finding.id}-evidence-${index}`} className="rounded-md border border-slate-800 bg-slate-900/60 p-3 text-xs">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                <span className="font-medium text-slate-300">{item.source} / {item.label}</span>
                {item.redacted && <Badge variant="outline" className="border-blue-500/30 text-blue-300">redacted</Badge>}
              </div>
              <p className="mt-2 break-words text-slate-400">{valuePreview(item.value ?? item.observed)}</p>
              {item.expected !== undefined && <p className="mt-1 text-slate-500">Expected: {valuePreview(item.expected)}</p>}
            </div>
          ))}
        </div>
      </div>
      <div>
        <p className="mb-2 text-[10px] font-bold uppercase tracking-wider text-slate-500">Suggested actions</p>
        <div className="space-y-2">
          {finding.suggestedActions.map((action, index) => (
            <div key={`${finding.id}-action-${index}`} className="flex items-center justify-between gap-3 rounded-md border border-slate-800 bg-slate-900/60 p-3">
              <div>
                <p className="text-xs font-medium text-slate-200">{action.label}</p>
                <p className="text-[11px] text-slate-500">Policy: {action.policyDecision} - executable: {String(action.executable)}</p>
              </div>
              {action.href && (
                <Button asChild size="icon" variant="ghost" className="h-8 w-8 text-slate-400 hover:text-slate-100">
                  <Link to={action.href}><ExternalLink className="h-4 w-4" /></Link>
                </Button>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
    </div>
  );
};

const RecommendationTable = ({ recommendations, onSnooze, onDismiss, onAccept, onCreatePlan, workingAction }: {
  recommendations: AiSecurityRecommendation[];
  onSnooze: (id: string) => void;
  onDismiss: (id: string) => void;
  onAccept: (id: string) => void;
  onCreatePlan: (id: string) => void;
  workingAction?: string | null;
}) => (
  <Table>
    <TableHeader>
      <TableRow className="border-slate-800">
        <TableHead className="text-slate-500">Recommendation</TableHead>
        <TableHead className="text-slate-500">Severity</TableHead>
        <TableHead className="text-slate-500">Policy</TableHead>
        <TableHead className="text-slate-500">Status</TableHead>
        <TableHead className="text-right text-slate-500">Actions</TableHead>
      </TableRow>
    </TableHeader>
    <TableBody>
      {recommendations.map((item) => (
        <TableRow key={item.id} className="border-slate-800">
          <TableCell>
            <div>
              <p className="font-medium text-slate-200">{item.title}</p>
              <p className="max-w-xl text-xs text-slate-500">{item.suggestedAction}</p>
            </div>
          </TableCell>
          <TableCell><Badge variant="outline" className={severityClass[item.severity]}>{item.severity}</Badge></TableCell>
          <TableCell className="text-slate-400">{item.policyDecision}</TableCell>
          <TableCell className={cn("text-sm", statusTone[item.status] || "text-slate-400")}>{item.status}</TableCell>
          <TableCell>
            <div className="flex justify-end gap-2">
              <Button disabled={workingAction?.startsWith(`recommendation:${item.id}:`) || !canRunRecommendationAction(item.status, "plan")} size="sm" variant="outline" className="border-blue-500/30 bg-blue-500/10 text-blue-100 disabled:opacity-60" onClick={() => onCreatePlan(item.id)}>
                {workingAction === `recommendation:${item.id}:plan` && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Plan
              </Button>
              <Button disabled={workingAction?.startsWith(`recommendation:${item.id}:`) || !canRunRecommendationAction(item.status, "accept")} size="sm" variant="outline" className="border-slate-700 bg-slate-900 text-slate-200 disabled:opacity-60" onClick={() => onAccept(item.id)}>
                {workingAction === `recommendation:${item.id}:accept` && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Accept
              </Button>
              <Button disabled={workingAction?.startsWith(`recommendation:${item.id}:`) || !canRunRecommendationAction(item.status, "snooze")} size="sm" variant="ghost" className="text-slate-400 disabled:opacity-60" onClick={() => onSnooze(item.id)}>
                {workingAction === `recommendation:${item.id}:snooze` && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Snooze
              </Button>
              <Button disabled={workingAction?.startsWith(`recommendation:${item.id}:`) || !canRunRecommendationAction(item.status, "dismiss")} size="sm" variant="ghost" className="text-slate-400 disabled:opacity-60" onClick={() => onDismiss(item.id)}>
                {workingAction === `recommendation:${item.id}:dismiss` && <Loader2 className="mr-2 h-4 w-4 animate-spin" />} Dismiss
              </Button>
            </div>
          </TableCell>
        </TableRow>
      ))}
    </TableBody>
  </Table>
);

const AiSecurityReviewer = () => {
  const navigate = useNavigate();
  const [scope, setScope] = useState<AiSecurityScope>("all");
  const [summary, setSummary] = useState<AiSecuritySummary | null>(null);
  const [findings, setFindings] = useState<AiSecurityFinding[]>([]);
  const [recommendations, setRecommendations] = useState<AiSecurityRecommendation[]>([]);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [workingAction, setWorkingAction] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (nextScope: AiSecurityScope = scope, showRefreshing = false) => {
    if (showRefreshing) setRefreshing(true);
    else setLoading(true);
    setError(null);
    try {
      const [summaryPayload, findingPayload, recPayload] = await Promise.all([
        appopsClient.getAiSecuritySummary(),
        appopsClient.getAiSecurityFindings(nextScope),
        appopsClient.getAiSecurityRecommendations(),
      ]);
      setSummary(summaryPayload);
      setFindings(findingPayload);
      setRecommendations(recPayload);
    } catch (loadError) {
      setError(formatOperatorError(loadError, "AI Security Reviewer laden mislukt."));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [scope]);

  useEffect(() => {
    load(scope);
  }, [load, scope]);

  const runReview = async () => {
    setRunning(true);
    try {
      const result: AiSecurityReviewResult = await appopsClient.runAiSecurityReview(scope);
      setSummary(result.summary);
      setFindings(result.findings);
      setRecommendations(result.recommendations);
      setError(null);
      showSuccess("Security review vernieuwd.");
    } catch (error) {
      showError(formatOperatorError(error, "Security review uitvoeren mislukt."));
    } finally {
      setRunning(false);
    }
  };

  const updateFinding = async (id: string, action: "acknowledge" | "dismiss") => {
    setWorkingAction(`finding:${id}:${action}`);
    try {
      const response = action === "acknowledge"
        ? await appopsClient.acknowledgeAiSecurityFinding(id)
        : await appopsClient.dismissAiSecurityFinding(id);
      if (response.finding) {
        setFindings(items => items.map(item => item.id === id ? response.finding as AiSecurityFinding : item));
      }
      showSuccess(action === "acknowledge" ? "Finding acknowledged." : "Finding dismissed.");
    } catch (error) {
      showError(formatOperatorError(error, "Finding bijwerken mislukt."));
    } finally {
      setWorkingAction(null);
    }
  };

  const updateRecommendation = async (id: string, action: "snooze" | "dismiss" | "accept") => {
    setWorkingAction(`recommendation:${id}:${action}`);
    try {
      const response = action === "snooze"
        ? await appopsClient.snoozeAiSecurityRecommendation(id)
        : action === "dismiss"
          ? await appopsClient.dismissAiSecurityRecommendation(id)
          : await appopsClient.acceptAiSecurityRecommendation(id);
      if (response.recommendation) {
        setRecommendations(items => items.map(item => item.id === id ? response.recommendation as AiSecurityRecommendation : item));
      }
      showSuccess(`Recommendation ${response.status}.`);
    } catch (error) {
      showError(formatOperatorError(error, "Recommendation bijwerken mislukt."));
    } finally {
      setWorkingAction(null);
    }
  };

  const createPlanFromFinding = async (id: string) => {
    setWorkingAction(`finding:${id}:plan`);
    try {
      await appopsClient.generateRemediationFromFinding(id);
      showSuccess("Remediation plan aangemaakt.");
      navigate("/ai/remediation-planner");
    } catch (error) {
      showError(formatOperatorError(error, "Plan aanmaken mislukt."));
      setWorkingAction(null);
    }
  };

  const createPlanFromRecommendation = async (id: string) => {
    setWorkingAction(`recommendation:${id}:plan`);
    try {
      await appopsClient.generateRemediationFromRecommendation(id);
      showSuccess("Remediation plan aangemaakt.");
      navigate("/ai/remediation-planner");
    } catch (error) {
      showError(formatOperatorError(error, "Plan aanmaken mislukt."));
      setWorkingAction(null);
    }
  };

  const openFindings = useMemo(() => findings.filter(item => item.status === "open"), [findings]);
  const connected = summary?.dataCompleteness.connectedSources || [];
  const missing = summary?.dataCompleteness.missingSources || [];
  const severityCounts = useMemo(() => ({
    critical: openFindings.filter(item => item.severity === "critical").length,
    high: openFindings.filter(item => item.severity === "high").length,
    medium: openFindings.filter(item => item.severity === "medium").length,
    info: openFindings.filter(item => item.severity === "info" || item.severity === "low").length,
  }), [openFindings]);
  const scoreBreakdown = summary?.scoreBreakdown;
  const coverageSources = scoreBreakdown?.coverageSources || {};
  const coverageStatus = scoreBreakdown?.coverageStatus || summary?.status || "unknown";
  const isCoverageIncomplete = summary?.status === "partial" || coverageStatus === "partial" || missing.length > 0;

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("ai_security")} />
      </div>
    );
  }

  if (error && !summary) {
    return (
      <div className="space-y-6">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <h2 className="text-3xl font-bold tracking-tight text-white">AI Security Reviewer</h2>
            <p className="mt-1 text-slate-400">Deterministische, read-only review van exposure, identity, secrets, policies en audit-signalen.</p>
          </div>
          <Button asChild variant="outline" className="border-slate-700 bg-slate-900 text-slate-200">
            <Link to="/safety"><ShieldCheck className="mr-2 h-4 w-4" /> Safety</Link>
          </Button>
        </div>
        <Card className="border-rose-500/25 bg-rose-500/5">
          <CardContent className="flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex gap-3">
              <AlertTriangle className="mt-0.5 h-5 w-5 text-rose-400" />
              <div>
                <h3 className="text-sm font-bold text-rose-100">AI Security Reviewer laden mislukt</h3>
                <p className="mt-1 text-sm text-rose-100/80">{error}</p>
              </div>
            </div>
            <Button onClick={() => void load(scope, true)} disabled={refreshing} variant="outline" className="border-rose-500/30 bg-slate-950 text-rose-100">
              <RefreshCw className={cn("mr-2 h-4 w-4", refreshing && "animate-spin")} /> Opnieuw proberen
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white">AI Security Reviewer</h2>
          <p className="mt-1 text-slate-400">Deterministische, read-only review van exposure, identity, secrets, policies en audit-signalen.</p>
        </div>
        <div className="flex w-full flex-col gap-2 sm:flex-row sm:flex-wrap lg:w-auto lg:justify-end">
          <Button asChild variant="outline" className="border-slate-700 bg-slate-900 text-slate-200">
            <Link to="/safety"><ShieldCheck className="mr-2 h-4 w-4" /> Safety</Link>
          </Button>
          <Button onClick={() => void load(scope, true)} disabled={refreshing || running} variant="outline" className="border-slate-700 bg-slate-900 text-slate-200">
            <RefreshCw className={cn("mr-2 h-4 w-4", refreshing && "animate-spin")} /> {refreshing ? "Refreshing" : "Refresh data"}
          </Button>
          <Button onClick={runReview} disabled={running} className="bg-blue-600 text-white hover:bg-blue-500">
            <Play className="mr-2 h-4 w-4" /> {running ? "Review running" : "Run review"}
          </Button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-100">
          Laatste refresh is mislukt: {error}
        </div>
      )}

      {isCoverageIncomplete && (
        <div className="rounded-lg border border-blue-500/30 bg-blue-500/10 p-4">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex gap-3">
              <Info className="mt-0.5 h-5 w-5 shrink-0 text-blue-300" />
              <div>
                <p className="text-sm font-semibold text-blue-100">Security coverage is incomplete.</p>
                <p className="mt-1 text-sm text-blue-200/80">Configure NPM, Authentik and Unraid connectors to improve review confidence.</p>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button asChild size="sm" variant="outline" className="border-blue-400/30 bg-blue-950/50 text-blue-100">
                <Link to="/connectors">Open Connector Settings</Link>
              </Button>
              <Button asChild size="sm" variant="outline" className="border-blue-400/30 bg-blue-950/50 text-blue-100">
                <Link to="/secrets">Open Secrets Vault</Link>
              </Button>
              <Button size="sm" onClick={runReview} disabled={running} className="bg-blue-600 text-white hover:bg-blue-500">
                Re-run Security Review
              </Button>
            </div>
          </div>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-3 2xl:grid-cols-6">
        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader className="pb-2"><CardTitle className="text-xs uppercase tracking-wider text-slate-500">Security score</CardTitle></CardHeader>
          <CardContent>
            <div className="flex items-end justify-between">
              <span className="text-4xl font-black text-white">{summary?.score ?? 0}</span>
              <ShieldAlert className={cn("h-8 w-8", statusTone[summary?.status || "unknown"] || "text-slate-500")} />
            </div>
            <Progress value={summary?.score ?? 0} className="mt-4 h-2" />
            <p className={cn("mt-3 text-sm font-medium", statusTone[summary?.status || "unknown"])}>{summary?.status || "loading"}</p>
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader className="pb-2"><CardTitle className="text-xs uppercase tracking-wider text-slate-500">Review status</CardTitle></CardHeader>
          <CardContent>
            <div className="flex items-end justify-between">
              <span className={cn("text-2xl font-black uppercase", statusTone[summary?.status || "unknown"] || "text-slate-300")}>{summary?.status || "loading"}</span>
              <AlertTriangle className="h-8 w-8 text-amber-400" />
            </div>
            <p className="mt-3 text-xs text-slate-500">{openFindings.length} open findings</p>
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader className="pb-2"><CardTitle className="text-xs uppercase tracking-wider text-slate-500">Data completeness</CardTitle></CardHeader>
          <CardContent>
            <span className="text-4xl font-black text-white">{summary?.dataCompleteness.percentage ?? 0}%</span>
            <p className="mt-3 text-xs text-slate-500">{connected.length} sources connected · {missing.length} missing</p>
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader className="pb-2"><CardTitle className="text-xs uppercase tracking-wider text-slate-500">Coverage status</CardTitle></CardHeader>
          <CardContent>
            <span className={cn("text-2xl font-black uppercase", statusTone[coverageStatus] || "text-slate-300")}>{coverageStatus}</span>
            <p className="mt-3 text-xs text-slate-500">Score confidence guardrail</p>
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader className="pb-2"><CardTitle className="text-xs uppercase tracking-wider text-slate-500">Findings</CardTitle></CardHeader>
          <CardContent>
            <div className="grid grid-cols-4 gap-2 text-center">
              {[
                ["Critical", severityCounts.critical, "text-rose-300"],
                ["High", severityCounts.high, "text-orange-300"],
                ["Medium", severityCounts.medium, "text-amber-300"],
                ["Info", severityCounts.info, "text-blue-300"],
              ].map(([label, value, tone]) => (
                <div key={label} className="rounded-md border border-slate-800 bg-slate-950/60 p-2">
                  <p className={cn("text-lg font-black", tone)}>{value}</p>
                  <p className="text-[10px] uppercase text-slate-500">{label}</p>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader className="pb-2"><CardTitle className="text-xs uppercase tracking-wider text-slate-500">Mode</CardTitle></CardHeader>
          <CardContent>
            <div className="flex items-center gap-3">
              <FileSearch className="h-8 w-8 text-blue-400" />
              <div>
                <p className="text-sm font-semibold text-slate-100">Rule-based</p>
                <p className="text-xs text-slate-500">No external AI calls</p>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      <Tabs value={scope} onValueChange={(value) => setScope(value as AiSecurityScope)} className="space-y-4">
        <TabsList className="flex h-auto flex-wrap justify-start bg-slate-950 p-1">
          {scopeTabs.map(item => <TabsTrigger key={item.value} value={item.value}>{item.label}</TabsTrigger>)}
        </TabsList>

        {scopeTabs.map(item => (
          <TabsContent key={item.value} value={item.value} className="space-y-4">
            <div className="grid min-w-0 gap-4 xl:grid-cols-[minmax(0,1fr)_420px]">
              <Card className="min-w-0 border-slate-800 bg-slate-900/50">
                <CardHeader className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                  <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">{item.label} findings</CardTitle>
                  <Badge variant="outline" className="border-slate-700 text-slate-300">{loading ? "loading" : `${findings.length} total`}</Badge>
                </CardHeader>
                <CardContent className="min-w-0 space-y-4 px-4 sm:px-6">
                  {findings.length === 0 && <EmptyState label="Geen findings voor deze scope." />}
                  {findings.map(finding => (
                    <FindingCard
                      key={finding.id}
                      finding={finding}
                      onAcknowledge={(id) => updateFinding(id, "acknowledge")}
                      onDismiss={(id) => updateFinding(id, "dismiss")}
                      onCreatePlan={createPlanFromFinding}
                      workingAction={workingAction}
                    />
                  ))}
                </CardContent>
              </Card>

              <div className="space-y-4">
                <Card className="border-slate-800 bg-slate-900/50">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Quick links</CardTitle></CardHeader>
                  <CardContent className="grid grid-cols-2 gap-2">
                    {[
                      { href: "/network", label: "Exposure", icon: Network },
                      { href: "/policies", label: "Policies", icon: SlidersHorizontal },
                      { href: "/secrets", label: "Secrets", icon: LockKeyhole },
                      { href: "/audit", label: "Audit", icon: Clock },
                    ].map(link => (
                      <Button key={link.href} asChild variant="outline" className="justify-start border-slate-700 bg-slate-950 text-slate-200">
                        <Link to={link.href}><link.icon className="mr-2 h-4 w-4" /> {link.label}</Link>
                      </Button>
                    ))}
                  </CardContent>
                </Card>

                <Card className="border-slate-800 bg-slate-900/50">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Sources</CardTitle></CardHeader>
                  <CardContent className="space-y-3">
                    <div>
                      <p className="mb-2 text-xs text-slate-500">Connected</p>
                      <div className="flex flex-wrap gap-2">
                        {connected.map(source => <Badge key={source} className="bg-emerald-500/10 text-emerald-300"><CheckCircle2 className="mr-1 h-3 w-3" />{source}</Badge>)}
                      </div>
                    </div>
                    <div>
                      <p className="mb-2 text-xs text-slate-500">Missing</p>
                      <div className="flex flex-wrap gap-2">
                        {missing.map(source => <Badge key={source} variant="outline" className="border-slate-700 text-slate-400">{source}</Badge>)}
                      </div>
                    </div>
                  </CardContent>
                </Card>

                <Card className="border-slate-800 bg-slate-900/50">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Coverage status</CardTitle></CardHeader>
                  <CardContent className="space-y-2">
                    {Object.keys(coverageSources).length === 0 && <p className="text-sm text-slate-500">No coverage source details reported.</p>}
                    {Object.entries(coverageSources).map(([source, detail]) => (
                      <div key={source} className="rounded-md border border-slate-800 bg-slate-950/60 p-3">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-sm font-medium text-slate-200">{source}</span>
                          <Badge variant="outline" className={cn("border-slate-700", statusTone[detail.status] || "text-slate-300")}>{detail.status}</Badge>
                        </div>
                        <p className="mt-1 text-xs text-slate-500">{detail.effectOnConfidence}</p>
                      </div>
                    ))}
                  </CardContent>
                </Card>

                <Card className="border-slate-800 bg-slate-900/50">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Missing sources</CardTitle></CardHeader>
                  <CardContent className="space-y-3">
                    {missing.length === 0 && <p className="text-sm text-slate-500">No missing connector sources.</p>}
                    {missing.map(source => (
                      <div key={source} className="rounded-md border border-slate-800 bg-slate-950/60 p-3">
                        <p className="text-sm font-medium text-slate-200">{source}</p>
                        <div className="mt-2 flex flex-wrap gap-2">
                          {(missingFieldMap[source] || ["connector settings"]).map(field => (
                            <Badge key={`${source}-${field}`} variant="outline" className="border-amber-500/30 bg-amber-500/10 text-amber-200">{field}</Badge>
                          ))}
                        </div>
                      </div>
                    ))}
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                      <Button asChild size="sm" variant="outline" className="border-slate-700 bg-slate-950 text-slate-200">
                        <Link to="/connectors">Test Connector</Link>
                      </Button>
                      <Button asChild size="sm" variant="outline" className="border-slate-700 bg-slate-950 text-slate-200">
                        <Link to="/connectors">Open Connector Settings</Link>
                      </Button>
                      <Button asChild size="sm" variant="outline" className="border-slate-700 bg-slate-950 text-slate-200">
                        <Link to="/secrets">Open Secrets Vault</Link>
                      </Button>
                    </div>
                  </CardContent>
                </Card>

                <Card className="border-slate-800 bg-slate-900/50">
                  <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Why this score?</CardTitle></CardHeader>
                  <CardContent className="space-y-3">
                    <div className="grid grid-cols-2 gap-2">
                      <div className="rounded-md border border-slate-800 bg-slate-950/60 p-3">
                        <p className="text-[10px] uppercase text-slate-500">Base</p>
                        <p className="text-xl font-black text-slate-100">{scoreBreakdown?.baseScore ?? 100}</p>
                      </div>
                      <div className="rounded-md border border-slate-800 bg-slate-950/60 p-3">
                        <p className="text-[10px] uppercase text-slate-500">Final</p>
                        <p className="text-xl font-black text-slate-100">{scoreBreakdown?.finalScore ?? summary?.score ?? 0}</p>
                      </div>
                    </div>
                    <div className="space-y-2">
                      {(scoreBreakdown?.penalties || []).slice(0, 8).map(penalty => (
                        <div key={`${penalty.findingId || penalty.source}-${penalty.reason}`} className="rounded-md border border-slate-800 bg-slate-950/60 p-3">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-medium text-slate-300">{penalty.source}</span>
                            <span className="text-xs font-semibold text-rose-300">-{penalty.points}</span>
                          </div>
                          <p className="mt-1 text-xs text-slate-500">{penalty.reason}</p>
                        </div>
                      ))}
                      {(scoreBreakdown?.penalties || []).length === 0 && <p className="text-sm text-slate-500">No score penalties.</p>}
                    </div>
                    <p className="text-xs text-slate-500">
                      Status is based on evidence severity, data completeness, coverage status and missing sources. Missing connector coverage lowers confidence but is not treated as a proven critical exposure by itself.
                    </p>
                  </CardContent>
                </Card>
              </div>
            </div>
          </TabsContent>
        ))}
      </Tabs>

      <Card className="border-slate-800 bg-slate-900/50">
        <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Recommendations</CardTitle></CardHeader>
        <CardContent className="p-0">
          {recommendations.length === 0
            ? <div className="p-6"><EmptyState label="Geen recommendations beschikbaar." /></div>
            : <RecommendationTable
                recommendations={recommendations}
                onSnooze={(id) => updateRecommendation(id, "snooze")}
                onDismiss={(id) => updateRecommendation(id, "dismiss")}
                onAccept={(id) => updateRecommendation(id, "accept")}
                onCreatePlan={createPlanFromRecommendation}
                workingAction={workingAction}
              />}
        </CardContent>
      </Card>
    </div>
  );
};

export default AiSecurityReviewer;
