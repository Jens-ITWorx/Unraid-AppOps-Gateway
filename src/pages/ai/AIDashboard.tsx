import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Activity, AlertCircle, AlertTriangle, ArrowRight, Database, RefreshCw, Shield, Sparkles, Zap } from "lucide-react";

import { appopsClient } from "@/api/appopsClient";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { buildAiDashboardView } from "@/lib/aiDashboardView";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { cn } from "@/lib/utils";
import { AIRecommendation, AISummary } from "@/types/ai";
import { formatOperatorError } from "@/lib/operatorError";

const AIDashboard = () => {
  const [summary, setSummary] = useState<AISummary | null>(null);
  const [recs, setRecs] = useState<AIRecommendation[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (showRefreshing = false) => {
    if (showRefreshing) setRefreshing(true);
    setError(null);
    try {
      const [summaryResponse, recommendationResponse] = await Promise.allSettled([
        appopsClient.getAISummary(),
        appopsClient.getAIRecommendations()
      ]);

      if (summaryResponse.status === "fulfilled") {
        setSummary(summaryResponse.value);
      } else {
        setSummary(null);
        setError(formatOperatorError(summaryResponse.reason, "AI Manager laden mislukt."));
      }

      setRecs(recommendationResponse.status === "fulfilled" ? recommendationResponse.value : []);
    } catch (loadError) {
      setSummary(null);
      setRecs([]);
      setError(formatOperatorError(loadError, "AI Manager laden mislukt."));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("ai_dashboard")} />
      </div>
    );
  }

  if (error || !summary) {
    return (
      <div className="space-y-6">
        <div className="app-page-header">
          <div>
            <p className="app-kicker mb-2 text-blue-400">Evidence-guided operations</p>
            <h2>AI Manager</h2>
            <p className="mt-1 text-sm text-slate-400">Read-only analyse en aanbevelingen voor je homelab.</p>
          </div>
        </div>
        <Card className="border-rose-500/25 bg-rose-500/5">
          <CardContent className="flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex gap-3">
              <AlertCircle className="mt-0.5 h-5 w-5 text-rose-400" />
              <div>
                <h3 className="text-sm font-bold text-rose-100">AI Manager laden mislukt</h3>
                <p className="mt-1 text-sm text-rose-100/80">{error || "AI status is niet beschikbaar."}</p>
              </div>
            </div>
            <Button onClick={() => void load(true)} disabled={refreshing} variant="outline" className="border-rose-500/30 bg-slate-950 text-rose-100">
              <RefreshCw className={cn("mr-2 h-4 w-4", refreshing && "animate-spin")} /> Opnieuw proberen
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  const dashboardView = buildAiDashboardView(summary);

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Evidence-guided operations</p>
          <h2>AI Manager</h2>
          <p className="mt-1 text-sm text-slate-400">Read-only analyse en aanbevelingen voor je homelab.</p>
        </div>
        <div className="flex gap-3">
          <Button onClick={() => void load(true)} disabled={refreshing} variant="outline" className="border-slate-800 bg-slate-950 text-slate-200">
            <RefreshCw className={cn("mr-2 h-4 w-4", refreshing && "animate-spin")} /> {refreshing ? "Refreshing" : "Refresh"}
          </Button>
          <div className={cn(
            "flex items-center gap-2 rounded-lg border px-4 py-2",
            summary.autopilotStatus === "active" ? "border-emerald-500/20 bg-emerald-500/10 text-emerald-500" : "border-slate-800 bg-slate-900 text-slate-500"
          )}>
            <Activity className="h-4 w-4" />
            <span className="text-xs font-bold uppercase">Autopilot: {summary.autopilotStatus}</span>
          </div>
        </div>
      </div>

      <Card className="signal-rail overflow-hidden border-slate-700 bg-slate-900">
        <CardContent className="p-6 pl-7">
          <h3 className="mb-3 flex items-center gap-2 text-base font-bold text-blue-300">
            <Sparkles className="h-5 w-5" /> Security-overzicht uit vaste controles
          </h3>
          <p className="max-w-5xl text-sm leading-7 text-slate-200">{summary.dailySummary}</p>
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 pt-4 text-xs text-slate-400">
            <div>
              <p className={summary.inference?.ready ? "text-emerald-300" : "text-amber-300"}>ModelForge tekstadvies: {summary.inference?.ready ? "beschikbaar" : summary.inference?.state || "status onbekend"}</p>
              {summary.inference?.lastInference && <p className="mt-1 break-words">Laatst gebruikt model: {summary.inference.lastInference.model} · {summary.inference.lastInference.revision}</p>}
            </div>
            <Button asChild variant="outline"><Link to="/settings?tab=ai">AI & ModelForge beheren</Link></Button>
          </div>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-6 md:grid-cols-3">
        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-xs font-bold uppercase tracking-widest text-slate-500">
              <AlertTriangle className="h-4 w-4 text-rose-500" /> Current Risks
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex items-baseline gap-2">
              <h3 className="text-3xl font-bold text-white">{summary.currentRisks}</h3>
              <span className="text-xs font-bold text-rose-500">ACTIE VEREIST</span>
            </div>
            <p className="mt-2 text-xs text-slate-500">{dashboardView.riskCopy}</p>
            <Button asChild variant="link" className="mt-4 h-auto p-0 text-[10px] font-bold uppercase text-blue-500">
              <Link to="/ai/recommendations">Bekijk Details</Link>
            </Button>
          </CardContent>
        </Card>

        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-xs font-bold uppercase tracking-widest text-slate-500">
              <Database className="h-4 w-4 text-amber-500" /> Storage Forecast
            </CardTitle>
          </CardHeader>
          <CardContent>
            <h3 className="text-lg font-bold text-white">{summary.storageForecast}</h3>
            <p className="mt-2 text-xs text-slate-500">{dashboardView.storageCopy}</p>
            <Button asChild variant="link" className="mt-4 h-auto p-0 text-[10px] font-bold uppercase text-blue-500">
              <Link to="/storage">Bekijk Storage</Link>
            </Button>
          </CardContent>
        </Card>

        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-xs font-bold uppercase tracking-widest text-slate-500">
              <Shield className="h-4 w-4 text-emerald-500" /> Security Score
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="flex items-baseline gap-2">
              <h3 className="text-3xl font-bold text-white">{summary.securityScore}%</h3>
              <span className={cn(
                "text-xs font-bold",
                dashboardView.securityTone === "emerald" ? "text-emerald-500" : dashboardView.securityTone === "amber" ? "text-amber-500" : "text-rose-500"
              )}>{dashboardView.securityLabel}</span>
            </div>
            <p className="mt-2 text-xs text-slate-500">{summary.recommendedActions} aanbeveling(en) beschikbaar.</p>
            <Button asChild variant="link" className="mt-4 h-auto p-0 text-[10px] font-bold uppercase text-blue-500">
              <Link to="/ai/security-reviewer">Review Security</Link>
            </Button>
          </CardContent>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-8 lg:grid-cols-2">
        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Top Recommendations</CardTitle></CardHeader>
          <CardContent className="space-y-4">
            {recs.slice(0, 3).map((rec) => (
              <div key={rec.id} className="group flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950 p-4 transition-colors hover:border-blue-500/30">
                <div className="flex items-center gap-4">
                  <div className={cn(
                    "h-2 w-2 rounded-full",
                    rec.severity === "high" ? "bg-rose-500" : rec.severity === "medium" ? "bg-amber-500" : "bg-blue-500"
                  )} />
                  <div>
                    <p className="text-sm font-bold text-slate-200">{rec.title}</p>
                    <p className="text-[10px] font-bold uppercase text-slate-500">Confidence: {Math.round(rec.confidence * 100)}%</p>
                  </div>
                </div>
                <Button asChild variant="ghost" size="icon" className="text-slate-500 group-hover:text-blue-400">
                  <Link to="/ai/recommendations" aria-label={`Open aanbeveling ${rec.title}`}>
                    <ArrowRight className="h-4 w-4" />
                  </Link>
                </Button>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card className="border-slate-800 bg-slate-900/50">
          <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">AI Activity</CardTitle></CardHeader>
          <CardContent className="space-y-6">
            {dashboardView.activityItems.map((item) => (
              <div key={item.title} className="flex items-center gap-4">
                <div className={cn(
                  "flex h-10 w-10 items-center justify-center rounded-full",
                  item.tone === "blue" ? "bg-blue-500/10 text-blue-500" : item.tone === "amber" ? "bg-amber-500/10 text-amber-500" : "bg-emerald-500/10 text-emerald-500"
                )}>
                  {item.tone === "blue" ? <Zap className="h-5 w-5" /> : <Shield className="h-5 w-5" />}
                </div>
                <div>
                  <p className="text-xs font-bold text-slate-200">{item.title}</p>
                  <p className="text-[10px] uppercase text-slate-500">{item.description}</p>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  );
};

export default AIDashboard;
