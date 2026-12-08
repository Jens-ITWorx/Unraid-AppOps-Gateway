import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { appopsClient } from "@/api/appopsClient";
import { JobRun, JobStatus } from "@/types/appops";
import { Card, CardContent } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { AlertCircle, CheckCircle2, Clock, ExternalLink, History, Loader2, RefreshCw, XCircle } from "lucide-react";
import { cn } from "@/lib/utils";
import { RiskBadge } from "@/components/RiskBadge";
import { PolicyBadge } from "@/components/PolicyAction";
import { showError, showSuccess } from "@/utils/toast";
import { buildJobRunView, filterJobRuns, formatJobDuration, parseJobSteps, type JobRunStatusFilter } from "@/lib/jobRunView";
import { buildJobCancelFollowup, type JobCancelFollowup } from "@/lib/jobCancelFollowup";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { formatOperatorError } from "@/lib/operatorError";

const statusTone: Record<JobStatus, { text: string; border: string; bg: string; icon: "running" | "success" | "failed" }> = {
  queued: { text: "text-blue-400", border: "border-blue-500/30", bg: "bg-blue-500/10", icon: "running" },
  running: { text: "text-blue-400", border: "border-blue-500/30", bg: "bg-blue-500/10", icon: "running" },
  succeeded: { text: "text-emerald-500", border: "border-slate-800", bg: "bg-emerald-500/10", icon: "success" },
  failed: { text: "text-rose-500", border: "border-slate-800", bg: "bg-rose-500/10", icon: "failed" },
  cancelled: { text: "text-amber-400", border: "border-slate-800", bg: "bg-amber-500/10", icon: "failed" },
};

const formatDateTime = (value?: string) => value ? new Date(value).toLocaleString() : "n/a";

const Jobs = () => {
  const [jobs, setJobs] = useState<JobRun[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyJobId, setBusyJobId] = useState<string | null>(null);
  const [cancelFollowups, setCancelFollowups] = useState<Record<string, JobCancelFollowup>>({});
  const [error, setError] = useState<string | null>(null);
  const [searchParams, setSearchParams] = useSearchParams();
  const query = searchParams.get("query") || "";
  const statusParam = searchParams.get("status");
  const statusFilter: JobRunStatusFilter = statusParam === "open" || statusParam === "failed" || statusParam === "closed" ? statusParam : "all";

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      setJobs(await appopsClient.getJobs());
    } catch (err) {
      setJobs([]);
      setError(formatOperatorError(err, "Jobs laden mislukt."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const searchMatches = useMemo(() => filterJobRuns(jobs, query), [jobs, query]);
  const visibleJobs = useMemo(() => filterJobRuns(searchMatches, "", statusFilter), [searchMatches, statusFilter]);

  const summary = useMemo(() => ({
    running: searchMatches.filter(job => ["queued", "running"].includes(job.status)).length,
    failed: searchMatches.filter(job => job.status === "failed").length,
    done: searchMatches.filter(job => ["succeeded", "cancelled"].includes(job.status)).length,
  }), [searchMatches]);

  const updateQuery = (value: string) => {
    const nextParams = new URLSearchParams(searchParams);
    if (value.trim()) nextParams.set("query", value);
    else nextParams.delete("query");
    setSearchParams(nextParams, { replace: true });
  };

  const updateStatusFilter = (value: JobRunStatusFilter) => {
    const nextParams = new URLSearchParams(searchParams);
    if (value === "all" || value === statusFilter) nextParams.delete("status");
    else nextParams.set("status", value);
    setSearchParams(nextParams);
  };

  const cancelJob = async (job: JobRun) => {
    setBusyJobId(job.id);
    try {
      const result = await appopsClient.cancelJob(job.id);
      setCancelFollowups((current) => ({
        ...current,
        [job.id]: buildJobCancelFollowup(job, result),
      }));
      if (result.success || result.result === "success") {
        showSuccess(result.message || "Job geannuleerd.");
        await load();
      } else {
        showError(result.message || "Job annuleren mislukt.");
      }
    } catch (err) {
      const message = formatOperatorError(err, "Job annuleren mislukt.");
      setCancelFollowups((current) => ({
        ...current,
        [job.id]: buildJobCancelFollowup(job, {
          success: false,
          result: "failed",
          message,
        }),
      }));
      showError(message);
    } finally {
      setBusyJobId(null);
    }
  };

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("jobs")} />
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white">Jobs & Runs</h2>
          <p className="text-slate-400 mt-1">Live overzicht van action jobs, status en auditsporen.</p>
        </div>
        <Button onClick={load} variant="outline" className="border-slate-800 bg-slate-900 text-slate-200">
          <RefreshCw className="mr-2 h-4 w-4" /> Refresh
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-3" role="group" aria-label="Filter jobs op status">
        {([
          { value: "open", label: "Open", count: summary.running, tone: "border-blue-500/20 bg-blue-500/5", labelTone: "text-blue-300" },
          { value: "failed", label: "Failed", count: summary.failed, tone: "border-rose-500/20 bg-rose-500/5", labelTone: "text-rose-300" },
          { value: "closed", label: "Closed", count: summary.done, tone: "border-slate-800 bg-slate-900/50", labelTone: "text-slate-400" },
        ] as const).map(filter => (
          <button
            key={filter.value}
            type="button"
            aria-pressed={statusFilter === filter.value}
            onClick={() => updateStatusFilter(filter.value)}
            className={cn(
              "rounded-lg border p-4 text-left transition-colors hover:border-blue-400/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 focus-visible:ring-offset-2 focus-visible:ring-offset-slate-950",
              filter.tone,
              statusFilter === filter.value && "border-blue-400 bg-blue-500/10 ring-1 ring-blue-400",
            )}
          >
            <span className="flex items-center justify-between gap-2">
              <span className={cn("text-[10px] font-bold uppercase tracking-wider", filter.labelTone)}>{filter.label}</span>
              {statusFilter === filter.value && <span className="flex items-center gap-1 text-[10px] font-semibold text-blue-200"><CheckCircle2 className="h-3 w-3" aria-hidden="true" /> Geselecteerd</span>}
            </span>
            <span className="block text-2xl font-black text-white">{filter.count}</span>
          </button>
        ))}
      </div>

      <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-900/50 p-4">
        <Input
          value={query}
          onChange={(event) => updateQuery(event.target.value)}
          aria-label="Zoek jobs op id, actie, target of audit-id"
          placeholder="Filter jobs op id, actie, target of audit-id..."
          className="border-slate-800 bg-slate-950 text-slate-200"
        />
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs text-slate-400" role="status">{visibleJobs.length} van {searchMatches.length} jobs zichtbaar{statusFilter !== "all" && ` · ${statusFilter === "open" ? "Open" : statusFilter === "failed" ? "Failed" : "Closed"}`}</p>
          <Button type="button" variant="outline" size="sm" aria-pressed={statusFilter === "all"} onClick={() => updateStatusFilter("all")} className={cn("border-slate-700 text-slate-300", statusFilter === "all" && "border-blue-400 text-blue-200")}>
            Alle jobs
          </Button>
        </div>
      </div>

      {error && (
        <div className="flex items-center justify-between gap-3 rounded-lg border border-rose-500/20 bg-rose-500/5 p-4 text-sm text-rose-300">
          <div className="flex items-center gap-2">
            <AlertCircle className="h-4 w-4" />
            <span>{error}</span>
          </div>
          <Button onClick={load} variant="outline" size="sm" className="border-rose-500/30 bg-slate-950 text-rose-100">
            Opnieuw proberen
          </Button>
        </div>
      )}

      {!error && visibleJobs.length === 0 && (
        <div className="flex flex-col items-center justify-center rounded-lg border border-slate-800 bg-slate-900/40 py-20 text-slate-500">
          <History className="mb-4 h-10 w-10 opacity-30" />
          <p>{query || statusFilter !== "all" ? "Geen jobs gevonden voor deze filters." : "Geen jobs gevonden."}</p>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4">
        {visibleJobs.map(job => {
          const tone = statusTone[job.status] || statusTone.failed;
          const jobView = buildJobRunView(job);
          const steps = parseJobSteps(job.stepsJson);
          const cancelFollowup = cancelFollowups[job.id];
          return (
            <Card key={job.id} className={cn("bg-slate-900/50 overflow-hidden", tone.border)}>
              <CardContent className="p-6">
                <div className="flex flex-col gap-6 xl:flex-row xl:items-center xl:justify-between">
                  <div className="flex items-start gap-4">
                    <div className={cn("flex h-10 w-10 items-center justify-center rounded-lg", tone.bg, tone.text)}>
                      {tone.icon === "running" ? <Loader2 className="h-5 w-5 animate-spin" /> : tone.icon === "success" ? <CheckCircle2 className="h-5 w-5" /> : <XCircle className="h-5 w-5" />}
                    </div>
                    <div>
                      <div className="flex flex-wrap items-center gap-3">
                        <h3 className="font-bold text-slate-100">{job.actionId}</h3>
                        <span className="rounded border border-slate-800 bg-slate-950 px-1.5 py-0.5 text-[9px] font-bold uppercase text-slate-500">{job.type}</span>
                        <span className={cn("text-[10px] font-bold uppercase tracking-wider", tone.text)}>{jobView.statusLabel}</span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-4 text-[10px] text-slate-500">
                        <span className="flex items-center gap-1"><Clock className="h-3 w-3" /> {formatDateTime(job.startedAt)}</span>
                        <span>Duration: {formatJobDuration(job.durationMs)}</span>
                        <span>Target: <span className="text-slate-300">{job.target}</span></span>
                        <span>Source: {job.source}</span>
                      </div>
                      {job.resultSummary && <p className="mt-2 text-xs text-slate-400">{job.resultSummary}</p>}
                      <p className="mt-2 text-xs text-slate-500">{jobView.operatorCopy}</p>
                    </div>
                  </div>

                  <div className="w-full xl:max-w-xs">
                    <div className="mb-2 flex justify-between text-[10px] font-bold uppercase">
                      <span className="text-slate-500">Progress</span>
                      <span className={tone.text}>{job.progress}%</span>
                    </div>
                    <Progress value={job.progress} className={cn(
                      "h-1.5 bg-slate-950",
                      ["queued", "running"].includes(job.status) && "[&>div]:bg-blue-500",
                      job.status === "succeeded" && "[&>div]:bg-emerald-500",
                      job.status === "failed" && "[&>div]:bg-rose-500",
                      job.status === "cancelled" && "[&>div]:bg-amber-500",
                    )} />
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <RiskBadge level={job.risk} />
                    <PolicyBadge decision={job.policyDecision} />
                    <Button asChild variant="ghost" size="sm" className="h-8 text-[10px] font-bold uppercase text-blue-400">
                      <Link to={jobView.auditHref}>
                        Audit <ExternalLink className="ml-1 h-3 w-3" />
                      </Link>
                    </Button>
                    {jobView.canCancel && (
                      <Button
                        onClick={() => cancelJob(job)}
                        disabled={busyJobId !== null}
                        variant="outline"
                        size="sm"
                        title="Annuleert alleen queued/running AppOps jobstate; geen externe rollback."
                        className="h-8 border-rose-500/20 text-[10px] font-bold uppercase text-rose-500"
                      >
                        {busyJobId === job.id ? <Loader2 className="mr-2 h-3 w-3 animate-spin" /> : null}
                        {busyJobId === job.id ? "Annuleren..." : "Cancel job"}
                      </Button>
                    )}
                  </div>
                </div>
                {cancelFollowup && (
                  <div className={cn(
                    "mt-5 rounded-lg border p-4 text-sm",
                    cancelFollowup.tone === "success"
                      ? "border-emerald-500/20 bg-emerald-500/5 text-emerald-100"
                      : "border-rose-500/20 bg-rose-500/5 text-rose-100",
                  )}>
                    <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                      <div>
                        <p className="font-bold">{cancelFollowup.title}</p>
                        <p className="mt-1 text-xs leading-5 text-slate-300">{cancelFollowup.message}</p>
                      </div>
                      <div className="flex shrink-0 flex-wrap gap-2">
                        {cancelFollowup.links.map(link => (
                          <Button key={`${job.id}-${link.href}`} asChild variant="outline" size="sm" className="h-8 border-slate-700 bg-slate-950 text-[10px] font-bold uppercase text-slate-200">
                            <Link to={link.href}>
                              {link.label} <ExternalLink className="ml-1 h-3 w-3" />
                            </Link>
                          </Button>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
                {steps.length > 0 && (
                  <div className="mt-5 grid gap-2 border-t border-slate-800 pt-4 md:grid-cols-3">
                    {steps.map((step, index) => (
                      <div key={`${job.id}-${step}-${index}`} className="rounded border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-400">
                        <span className="mr-2 text-slate-600">{index + 1}.</span>{step}
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          );
        })}
      </div>
    </div>
  );
};

export default Jobs;
