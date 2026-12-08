import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Activity, AlertCircle, BriefcaseBusiness, History, RefreshCw } from "lucide-react";

import { appopsClient } from "@/api/appopsClient";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { buildLiveActivityFeedView, type LiveActivityFeedView } from "@/lib/liveActivityFeedView";
import type { AuditEvent, JobRun } from "@/types/appops";

interface LiveActivityFeedProps {
  className?: string;
}

const emptyView: LiveActivityFeedView = buildLiveActivityFeedView({ audits: [], jobs: [] });

const toneClass = {
  success: "border-emerald-500/20 bg-emerald-500/5 text-emerald-200",
  warning: "border-amber-500/20 bg-amber-500/5 text-amber-200",
  error: "border-rose-500/20 bg-rose-500/5 text-rose-200",
  info: "border-blue-500/20 bg-blue-500/5 text-blue-200",
};

const formatFeedTime = (timestamp: string): string => {
  if (!timestamp) return "geen tijd";
  const parsed = new Date(timestamp);
  if (Number.isNaN(parsed.getTime())) return "onbekend";
  return parsed.toLocaleString("nl-BE", {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
};

export const LiveActivityFeed = ({ className }: LiveActivityFeedProps) => {
  const [view, setView] = useState<LiveActivityFeedView>(emptyView);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    const [auditResult, jobsResult] = await Promise.allSettled([
      appopsClient.getAuditLogs(50),
      appopsClient.getJobs(),
    ]);

    const audits: AuditEvent[] = auditResult.status === "fulfilled" ? auditResult.value : [];
    const jobs: JobRun[] = jobsResult.status === "fulfilled" ? jobsResult.value : [];

    setView(buildLiveActivityFeedView({
      audits,
      jobs,
      auditError: auditResult.status === "rejected" ? String(auditResult.reason instanceof Error ? auditResult.reason.message : auditResult.reason) : null,
      jobsError: jobsResult.status === "rejected" ? String(jobsResult.reason instanceof Error ? jobsResult.reason.message : jobsResult.reason) : null,
    }));
    setLoading(false);
  };

  useEffect(() => {
    void load();
  }, []);

  return (
    <div className={cn("flex flex-col overflow-hidden rounded-md border border-slate-800 bg-slate-950", className)}>
      <div className="flex flex-col gap-3 border-b border-slate-800 bg-slate-900 px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2">
          <Activity className="h-4 w-4 text-blue-400" />
          <div>
            <p className="text-[10px] font-bold uppercase tracking-widest text-slate-400">Live activity</p>
            <p className="text-xs text-slate-500">Audit en Jobs, zonder gesimuleerde output.</p>
          </div>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void load()}
          disabled={loading}
          className="h-8 border-slate-800 bg-slate-950 text-slate-300"
        >
          <RefreshCw className={cn("mr-2 h-3 w-3", loading && "animate-spin")} />
          Refresh
        </Button>
      </div>

      {view.partialWarning && (
        <div className="border-b border-amber-500/20 bg-amber-500/5 px-4 py-3 text-xs text-amber-100">
          <div className="flex items-center gap-2">
            <AlertCircle className="h-3.5 w-3.5 shrink-0" />
            <span>{view.partialWarning}</span>
          </div>
        </div>
      )}

      <div className="min-h-0 flex-1 overflow-y-auto p-4">
        {loading && !view.rows.length ? (
          <div className="flex h-full items-center justify-center gap-3 text-sm text-slate-400">
            <RefreshCw className="h-4 w-4 animate-spin text-blue-400" />
            Live activiteit laden...
          </div>
        ) : view.rows.length ? (
          <div className="space-y-3">
            {view.rows.map((row) => {
              const Icon = row.kind === "job" ? BriefcaseBusiness : History;
              return (
                <div key={row.id} className={cn("rounded-lg border p-3", toneClass[row.tone])}>
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <Icon className="h-3.5 w-3.5 shrink-0" />
                        <p className="truncate text-sm font-bold text-slate-100">{row.title}</p>
                      </div>
                      <p className="mt-1 truncate text-xs opacity-80">{row.subtitle}</p>
                      {typeof row.progress === "number" && (
                        <p className="mt-1 text-[10px] uppercase tracking-wider opacity-70">Progress {row.progress}%</p>
                      )}
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <span className="text-[10px] uppercase tracking-wider opacity-70">{formatFeedTime(row.timestamp)}</span>
                      <Button asChild variant="outline" size="sm" className="h-7 border-current/20 bg-slate-950/70 px-2 text-[10px] font-bold uppercase">
                        <Link to={row.href}>Open</Link>
                      </Button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="flex h-full flex-col justify-center rounded-lg border border-slate-800 bg-slate-900/50 p-6 text-center">
            <p className="text-sm font-bold text-slate-200">{view.emptyTitle}</p>
            <p className="mt-2 text-xs leading-relaxed text-slate-500">{view.emptyMessage}</p>
          </div>
        )}
      </div>
    </div>
  );
};
