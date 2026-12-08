import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  ArrowUpRight,
  ClipboardList,
  FileSearch,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import { appopsClient } from "@/api/appopsClient";
import type { SafetyDashboard, SafetySeverity, SafetySummary } from "@/types/appops";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { isIgnorableLoadError } from "@/lib/ignoredLoadError";
import { buildSafetyActionErrorFeedback, buildSafetyPlanFeedback, buildSafetyStateFeedback, type SafetyActionFeedback } from "@/lib/safetyActionFeedback";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { cn } from "@/lib/utils";
import { formatOperatorError } from "@/lib/operatorError";

const severityTone: Record<SafetySeverity, string> = {
  info: "border-slate-600 bg-slate-500/10 text-slate-300",
  low: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  medium: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  high: "border-orange-500/30 bg-orange-500/10 text-orange-300",
  critical: "border-rose-500/30 bg-rose-500/10 text-rose-300",
};

const statusTone: Record<SafetySummary["status"], string> = {
  healthy: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  warning: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  critical: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  partial: "border-blue-500/30 bg-blue-500/10 text-blue-300",
  unknown: "border-slate-600 bg-slate-500/10 text-slate-300",
};

const formatEvidence = (value: unknown) => {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return "Evidence beschikbaar";
  }
};

const Safety = () => {
  const [dashboard, setDashboard] = useState<SafetyDashboard | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState("all");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [actionFeedback, setActionFeedback] = useState<SafetyActionFeedback | null>(null);
  const findingsRegionRef = useRef<HTMLDivElement>(null);

  const load = async () => {
    const dashboardData = await appopsClient.getSafetyDashboard();
    setDashboard(dashboardData);
  };

  useEffect(() => {
    let mounted = true;
    const run = async () => {
      let ignored = false;
      try {
        await load();
        if (mounted) setError(null);
      } catch (loadError) {
        ignored = isIgnorableLoadError(loadError);
        if (ignored) return;
        if (mounted) setError(formatOperatorError(loadError, "Safety Center laden mislukt."));
      } finally {
        if (mounted && !ignored) setLoading(false);
      }
    };
    void run();
    return () => {
      mounted = false;
    };
  }, []);

  const summary = dashboard?.summary ?? null;
  const sections = useMemo(() => dashboard?.sections ?? [], [dashboard]);
  const findings = useMemo(() => dashboard?.findings ?? [], [dashboard]);
  const recommendations = useMemo(() => dashboard?.recommendations ?? [], [dashboard]);
  const breakdown = dashboard?.scoreBreakdown ?? null;

  const filteredFindings = useMemo(() => {
    const term = query.trim().toLowerCase();
    return findings.filter(finding => {
      if (finding.status !== "open") return false;
      if (severityFilter !== "all" && finding.severity !== severityFilter) return false;
      if (categoryFilter !== "all" && finding.category !== categoryFilter) return false;
      if (!term) return true;
      return `${finding.title} ${finding.description} ${finding.affectedResources.join(" ")}`.toLowerCase().includes(term);
    });
  }, [categoryFilter, findings, query, severityFilter]);

  const openRecommendations = recommendations.filter(item => item.status === "open");
  const categories = Array.from(new Set(findings.map(item => item.category))).sort();
  const hasFilters = severityFilter !== "all" || categoryFilter !== "all" || query.trim() !== "";

  const resetFilters = () => {
    setSeverityFilter("all");
    setCategoryFilter("all");
    setQuery("");
  };

  const selectSummarySeverity = (severity: SafetySeverity) => {
    setSeverityFilter(current => current === severity ? "all" : severity);
    setCategoryFilter("all");
    setQuery("");
    requestAnimationFrame(() => {
      const region = findingsRegionRef.current;
      if (!region) return;
      region.focus({ preventScroll: true });
      region.scrollIntoView({
        behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth",
        block: "start",
      });
    });
  };

  const refresh = async () => {
    if (refreshing) return;
    setRefreshing(true);
    setActionFeedback(null);
    try {
      const refreshed = await appopsClient.refreshSafety();
      setDashboard(refreshed);
      setError(null);
    } catch (refreshError) {
      setError(formatOperatorError(refreshError, "Safety refresh mislukt."));
    } finally {
      setRefreshing(false);
    }
  };

  const mutateFinding = async (id: string, action: "ack" | "dismiss") => {
    const busyKey = `${action}-${id}`;
    setActionBusy(busyKey);
    setActionFeedback(null);
    try {
      const result = action === "ack"
        ? await appopsClient.acknowledgeSafetyFinding(id)
        : await appopsClient.dismissSafetyFinding(id);
      setActionFeedback(buildSafetyStateFeedback("finding", id, result.status));
      await load();
    } catch (mutationError) {
      setActionFeedback(buildSafetyActionErrorFeedback(action === "ack" ? "Finding acknowledge" : "Finding dismiss", mutationError));
    } finally {
      setActionBusy(null);
    }
  };

  const dismissRecommendation = async (id: string) => {
    setActionBusy(`dismiss-rec-${id}`);
    setActionFeedback(null);
    try {
      const result = await appopsClient.dismissSafetyRecommendation(id);
      setActionFeedback(buildSafetyStateFeedback("recommendation", id, result.status));
      await load();
    } catch (mutationError) {
      setActionFeedback(buildSafetyActionErrorFeedback("Recommendation dismiss", mutationError));
    } finally {
      setActionBusy(null);
    }
  };

  const createPlan = async (id: string) => {
    setActionBusy(`plan-${id}`);
    setActionFeedback(null);
    try {
      const result = await appopsClient.createSafetyRemediationPlan(id);
      setActionFeedback(buildSafetyPlanFeedback(id, result));
      await load();
    } catch (mutationError) {
      setActionFeedback(buildSafetyActionErrorFeedback("Remediation plan", mutationError));
    } finally {
      setActionBusy(null);
    }
  };

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("safety")} />
      </div>
    );
  }

  if (error || !summary || !breakdown) {
    return (
      <div className="space-y-6">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white">Safety Center</h2>
          <p className="mt-1 text-slate-400">Centrale safety cockpit voor coverage, findings en niet-uitvoerende aanbevelingen.</p>
        </div>
        <Card className="border-rose-500/25 bg-rose-500/5">
          <CardContent className="flex gap-3 p-5">
            <AlertTriangle className="mt-0.5 h-5 w-5 text-rose-400" />
            <div>
              <h3 className="text-sm font-bold text-rose-100">Safety Center laden mislukt</h3>
              <p className="mt-1 text-sm text-rose-100/80">{error || "Safety data is niet beschikbaar."}</p>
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
          <p className="app-kicker mb-2 text-blue-400">Governance posture</p>
          <h2>Safety Center</h2>
          <p className="mt-1 text-sm text-slate-400">Rule-based cockpit voor exposure, auth, secrets, policies, inventory, media, Unraid en audit.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button onClick={refresh} disabled={refreshing} className="bg-blue-600 text-white hover:bg-blue-500">
            {refreshing ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <RefreshCw className="mr-2 h-4 w-4" />} Refresh
          </Button>
          <Button asChild variant="outline" className="border-slate-700 bg-slate-950 text-slate-200">
            <Link to="/ai/security-reviewer"><FileSearch className="mr-2 h-4 w-4" /> AI Security</Link>
          </Button>
          <Button asChild variant="outline" className="border-slate-700 bg-slate-950 text-slate-200">
            <Link to="/ai/remediation-planner"><ClipboardList className="mr-2 h-4 w-4" /> Planner</Link>
          </Button>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1.45fr)_minmax(320px,0.75fr)]">
        <Card className="signal-rail border-slate-700 bg-slate-900/60">
          <CardContent className="grid gap-6 p-6 md:grid-cols-[auto_1fr] md:items-center">
            <div className="flex h-32 w-32 items-center justify-center rounded-full border border-blue-500/30 bg-blue-500/5">
              <div className="text-center">
                <p className="font-mono text-4xl font-semibold text-white">{summary.score}</p>
                <p className="text-[10px] font-bold uppercase tracking-wider text-blue-300">score</p>
              </div>
            </div>
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-3">
                <Badge className={cn("uppercase", statusTone[summary.status])}>{summary.status}</Badge>
                <span className="text-xs text-slate-400">Completeness {summary.dataCompleteness.percentage}%</span>
                <span className="text-xs text-slate-500">Generated {new Date(summary.generatedAt).toLocaleString()}</span>
              </div>
              {dashboard && (
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                  <Badge variant="outline" className={cn(
                    "border-slate-700 uppercase",
                    dashboard.cache.source === "stale" ? "border-amber-500/30 text-amber-300" : dashboard.cache.hit ? "text-blue-300" : "text-emerald-300"
                  )}>
                    {dashboard.cache.source === "stale" ? "stale" : dashboard.cache.hit ? "cache hit" : "fresh"}
                  </Badge>
                  <span>TTL {dashboard.cache.ttlSeconds}s</span>
                  <span>Generated in {dashboard.cache.generationDurationMs}ms</span>
                  <span>Expires {new Date(dashboard.cache.expiresAt).toLocaleTimeString()}</span>
                </div>
              )}
              {dashboard?.cache.source === "stale" && (
                <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-100">
                  Nieuwe analyse kon niet worden opgebouwd; Safety toont de laatste geldige snapshot. Gebruik Refresh om opnieuw te proberen.
                </div>
              )}
              <Progress value={summary.score} className="h-2 bg-slate-950" />
              <div role="group" aria-label="Filter findings op ernst" className="grid grid-cols-3 gap-3">
                <SeverityMetric label="Critical" value={summary.criticalCount} tone="text-rose-300" selected={severityFilter === "critical"} onClick={() => selectSummarySeverity("critical")} />
                <SeverityMetric label="High" value={summary.highCount} tone="text-orange-300" selected={severityFilter === "high"} onClick={() => selectSummarySeverity("high")} />
                <SeverityMetric label="Medium" value={summary.mediumCount} tone="text-amber-300" selected={severityFilter === "medium"} onClick={() => selectSummarySeverity("medium")} />
              </div>
            </div>
          </CardContent>
        </Card>

        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm font-bold uppercase tracking-wider text-slate-400">
              <ShieldCheck className="h-4 w-4 text-blue-400" /> Score Breakdown
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-2 gap-3">
              <Metric label="Base" value={breakdown.baseScore} />
              <Metric label="Final" value={breakdown.finalScore} />
            </div>
            <p className="text-xs leading-5 text-slate-400">{breakdown.explanation}</p>
            <p className="text-xs leading-5 text-blue-200">{breakdown.missingCoverageImpact}</p>
            {breakdown.missingSources.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {breakdown.missingSources.map(source => <Badge key={source} variant="outline" className="border-slate-700 text-slate-300">{source}</Badge>)}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {actionFeedback && (
        <Card className={cn(
          "border",
          actionFeedback.tone === "success" && "border-emerald-500/25 bg-emerald-500/5",
          actionFeedback.tone === "warning" && "border-amber-500/25 bg-amber-500/5",
          actionFeedback.tone === "error" && "border-rose-500/25 bg-rose-500/5",
        )}>
          <CardContent className="flex flex-col gap-3 p-4 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <h3 className={cn(
                "text-sm font-bold",
                actionFeedback.tone === "success" && "text-emerald-100",
                actionFeedback.tone === "warning" && "text-amber-100",
                actionFeedback.tone === "error" && "text-rose-100",
              )}>{actionFeedback.title}</h3>
              <p className="mt-1 text-xs leading-5 text-slate-300">{actionFeedback.description}</p>
            </div>
            <div className="flex flex-wrap gap-2">
              {actionFeedback.links.map((link) => (
                <Button key={`${link.label}-${link.href}`} asChild size="sm" variant="outline" className="border-slate-700 bg-slate-950 text-slate-200">
                  <Link to={link.href}>{link.label}</Link>
                </Button>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      <div className="grid overflow-hidden rounded-md border border-slate-800 bg-slate-900 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
        {sections.map(section => (
          <Link key={section.id} to={section.href} className="border-b border-r border-slate-800">
            <div className="h-full bg-slate-900 transition-colors hover:bg-slate-800">
              <div className="space-y-4 p-5">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <h3 className="font-bold text-slate-100">{section.title}</h3>
                    <p className="mt-1 text-xs leading-5 text-slate-500">{section.summary}</p>
                  </div>
                  <Badge className={cn("uppercase", statusTone[section.status])}>{section.status}</Badge>
                </div>
                <div className="grid grid-cols-3 gap-3 text-xs">
                  <Metric label="Score" value={section.score} />
                  <Metric label="Findings" value={section.findingsCount} />
                  <Metric label="Recs" value={section.recommendationsCount} />
                </div>
                <Progress value={section.dataCompleteness} className="h-1.5 bg-slate-950" />
              </div>
            </div>
          </Link>
        ))}
      </div>

      <div className="grid gap-8 xl:grid-cols-[1.6fr_1fr]">
        <Card
          ref={findingsRegionRef}
          id="safety-findings"
          role="region"
          aria-labelledby="safety-findings-heading"
          tabIndex={-1}
          className="scroll-mt-6 border-slate-800 bg-slate-900/50 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-400/50"
        >
          <CardHeader className="space-y-4">
            <div className="flex items-center justify-between gap-3">
              <CardTitle id="safety-findings-heading" className="flex items-center gap-2 text-sm font-bold uppercase tracking-wider text-slate-400">
                <ShieldAlert className="h-4 w-4 text-amber-400" /> Findings
              </CardTitle>
              <div className="flex flex-wrap items-center justify-end gap-2">
                {hasFilters && (
                  <Button size="sm" variant="ghost" className="text-blue-300 hover:text-blue-200" onClick={resetFilters}>Filters wissen</Button>
                )}
                <Badge role="status" variant="outline" className="border-slate-700 text-slate-300">
                  {filteredFindings.length} open{severityFilter !== "all" ? ` · ${severityFilter}` : ""}
                </Badge>
              </div>
            </div>
            <div className="grid gap-3 md:grid-cols-[1fr_160px_180px]">
              <Input aria-label="Zoek findings" value={query} onChange={event => setQuery(event.target.value)} placeholder="Zoek findings" className="border-slate-800 bg-slate-950 text-slate-100" />
              <Select value={severityFilter} onValueChange={setSeverityFilter}>
                <SelectTrigger aria-label="Filter op ernst" className="border-slate-800 bg-slate-950 text-slate-200"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">Alle severity</SelectItem>
                  {["critical", "high", "medium", "low", "info"].map(value => <SelectItem key={value} value={value}>{value}</SelectItem>)}
                </SelectContent>
              </Select>
              <Select value={categoryFilter} onValueChange={setCategoryFilter}>
                <SelectTrigger aria-label="Filter op categorie" className="border-slate-800 bg-slate-950 text-slate-200"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">Alle categorieen</SelectItem>
                  {categories.map(value => <SelectItem key={value} value={value}>{value}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            {filteredFindings.length === 0 && (
              <p className="rounded-lg border border-slate-800 bg-slate-950 p-4 text-sm text-slate-400">
                {hasFilters ? "Geen open findings voor deze filters. Wis de filters om alle open findings te bekijken." : "Geen open findings. Er zijn momenteel geen open waarschuwingen."}
              </p>
            )}
            {filteredFindings.map(finding => (
              <div key={finding.id} className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge className={severityTone[finding.severity]}>{finding.severity}</Badge>
                      <Badge variant="outline" className="border-slate-700 text-slate-300">{finding.category}</Badge>
                    </div>
                    <h3 className="mt-3 font-bold text-slate-100">{finding.title}</h3>
                    <p className="mt-1 text-sm leading-6 text-slate-400">{finding.description}</p>
                  </div>
                  <div className="flex shrink-0 gap-2">
                    <Button size="sm" variant="outline" className="border-slate-700 bg-slate-900" disabled={Boolean(actionBusy)} onClick={() => void mutateFinding(finding.id, "ack")}>
                      {actionBusy === `ack-${finding.id}` && <Loader2 className="mr-2 h-3 w-3 animate-spin" />} Ack
                    </Button>
                    <Button size="sm" variant="outline" className="border-slate-700 bg-slate-900" disabled={Boolean(actionBusy)} onClick={() => void mutateFinding(finding.id, "dismiss")}>
                      {actionBusy === `dismiss-${finding.id}` && <Loader2 className="mr-2 h-3 w-3 animate-spin" />} Dismiss
                    </Button>
                  </div>
                </div>
                <div className="mt-4 grid gap-3 md:grid-cols-2">
                  <div>
                    <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Affected</p>
                    <p className="mt-1 text-xs text-slate-300">{finding.affectedResources.join(", ") || "n/a"}</p>
                  </div>
                  <div>
                    <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Evidence</p>
                    <p className="mt-1 line-clamp-2 text-xs text-slate-300">{finding.evidence.slice(0, 2).map(formatEvidence).join(" | ")}</p>
                  </div>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>

        <div className="space-y-8">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm font-bold uppercase tracking-wider text-slate-400">
                <SlidersHorizontal className="h-4 w-4 text-blue-400" /> Coverage
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              {Object.entries(summary.coverageStatus).map(([source, detail]) => (
                <div key={source} className="flex items-center justify-between rounded-md border border-slate-800 bg-slate-950 px-3 py-2">
                  <span className="text-xs font-medium text-slate-300">{detail.label || source}</span>
                  <Badge variant="outline" className={cn("uppercase", detail.status === "connected" ? "border-emerald-500/30 text-emerald-300" : "border-amber-500/30 text-amber-300")}>{detail.status}</Badge>
                </div>
              ))}
            </CardContent>
          </Card>

          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader>
              <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Quick Actions</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-2">
              <QuickAction to="/setup" label="Connector Setup" />
              <QuickAction to="/secrets" label="Secrets" />
              <QuickAction to="/policies" label="Policies" />
              <QuickAction to="/inventory" label="Inventory" />
              <QuickAction to="/network" label="Exposure" />
              <QuickAction to="/media-pipeline" label="Media Pipeline" />
            </CardContent>
          </Card>
        </div>
      </div>

      <Card className="border-slate-800 bg-slate-900/50">
        <CardHeader>
          <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Recommendations</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-4 md:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
          {openRecommendations.map(recommendation => (
            <div key={recommendation.id} className="rounded-lg border border-slate-800 bg-slate-950 p-4">
              <div className="mb-3 flex items-center justify-between gap-3">
                <Badge className={severityTone[recommendation.severity]}>{recommendation.severity}</Badge>
                <span className="text-[10px] uppercase tracking-wider text-slate-500">{recommendation.confidence}</span>
              </div>
              <h3 className="font-bold text-slate-100">{recommendation.title}</h3>
              <p className="mt-2 text-xs leading-5 text-slate-400">{recommendation.description}</p>
              <div className="mt-4 flex flex-wrap gap-2">
                <Button asChild size="sm" variant="outline" className="border-slate-700 bg-slate-900">
                  <Link to={recommendation.href}><ArrowUpRight className="mr-2 h-4 w-4" /> Open</Link>
                </Button>
                {recommendation.canCreateRemediationPlan && (
                  <Button size="sm" variant="outline" disabled={Boolean(actionBusy)} className="border-blue-500/30 bg-blue-500/10 text-blue-200" onClick={() => void createPlan(recommendation.id)}>
                    {actionBusy === `plan-${recommendation.id}` && <Loader2 className="mr-2 h-3 w-3 animate-spin" />} Plan
                  </Button>
                )}
                <Button size="sm" variant="ghost" disabled={Boolean(actionBusy)} className="text-slate-400" onClick={() => void dismissRecommendation(recommendation.id)}>
                  {actionBusy === `dismiss-rec-${recommendation.id}` && <Loader2 className="mr-2 h-3 w-3 animate-spin" />} Dismiss
                </Button>
              </div>
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
};

const Metric = ({ label, value, tone }: { label: string; value: number; tone?: string }) => (
  <div className="rounded-md border border-slate-800 bg-slate-950 p-3">
    <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">{label}</p>
    <p className={cn("mt-1 text-xl font-black text-white", tone)}>{value}</p>
  </div>
);

const SeverityMetric = ({ label, value, tone, selected, onClick }: { label: string; value: number; tone: string; selected: boolean; onClick: () => void }) => (
  <button
    type="button"
    aria-label={`${label}: ${value} open findings`}
    aria-pressed={selected}
    aria-controls="safety-findings"
    onClick={onClick}
    className={cn(
      "rounded-md border p-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-900 motion-reduce:transition-none",
      selected ? "border-blue-400/70 bg-blue-500/10 ring-1 ring-blue-400/50" : "border-slate-800 bg-slate-950 hover:border-slate-600 hover:bg-slate-800",
    )}
  >
    <span className={cn("block text-[10px] font-bold uppercase tracking-wider", selected ? "text-blue-200" : "text-slate-400")}>{label}</span>
    <span className={cn("mt-1 block text-xl font-black", tone)}>{value}</span>
    <span className={cn("mt-2 block text-[10px]", selected ? "text-blue-200" : "text-slate-500")}>{selected ? "Filter actief" : "Toon findings"}</span>
  </button>
);

const QuickAction = ({ to, label }: { to: string; label: string }) => (
  <Button asChild variant="outline" className="justify-between border-slate-800 bg-slate-950 text-slate-200">
    <Link to={to}>{label}<ArrowUpRight className="h-4 w-4" /></Link>
  </Button>
);

export default Safety;
