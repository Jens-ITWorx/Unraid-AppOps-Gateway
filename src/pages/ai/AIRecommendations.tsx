import { useEffect, useState } from "react";
import { appopsClient } from "@/api/appopsClient";
import { AIRecommendation } from "@/types/ai";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { Sparkles, X, Clock, Info, Zap } from "lucide-react";
import { cn } from "@/lib/utils";
import { RiskBadge } from "@/components/RiskBadge";
import { getAiRecommendationActions } from "@/lib/aiRecommendationView";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";

const AIRecommendations = () => {
  const [recs, setRecs] = useState<AIRecommendation[]>([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState<string>('open');
  type RecommendationStatus = AIRecommendation['status'];

  useEffect(() => {
    appopsClient.getAIRecommendations().then(data => {
      setRecs(data);
      setLoading(false);
    });
  }, []);

  const handleStatus = (id: string, status: RecommendationStatus) => {
    setRecs(prev => prev.map(r => r.id === id ? { ...r, status } : r));
  };

  const filtered = recs.filter(r => r.status === filter);
  const actions = getAiRecommendationActions();

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("ai_recommendations")} />
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <div className="flex items-end justify-between">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white flex items-center gap-3">
            <Zap className="w-8 h-8 text-amber-500" /> AI Recommendations
          </h2>
          <p className="text-slate-400 mt-1">Gedetecteerde optimalisaties en beveiligingsverbeteringen.</p>
        </div>
        <div className="flex gap-2">
          {['open', 'applied', 'snoozed'].map(s => (
            <Button 
              key={s}
              variant="outline" 
              size="sm"
              className={cn("bg-slate-900 border-slate-800 text-[10px] uppercase font-bold", filter === s && "border-blue-500 text-blue-400")}
              onClick={() => setFilter(s)}
            >
              {s}
            </Button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6">
        {filtered.map(rec => (
          <Card key={rec.id} className="bg-slate-900/50 border-slate-800 overflow-hidden group">
            <div className={cn(
              "h-1 w-full",
              rec.severity === 'high' ? "bg-rose-500" : rec.severity === 'medium' ? "bg-amber-500" : "bg-blue-500"
            )} />
            <CardContent className="p-6">
              <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-8">
                <div className="flex-1 space-y-4">
                  <div className="flex items-center gap-4">
                    <div className={cn(
                      "w-10 h-10 rounded-lg flex items-center justify-center",
                      rec.severity === 'high' ? "bg-rose-500/10 text-rose-500" : "bg-blue-500/10 text-blue-500"
                    )}>
                      <Sparkles className="w-5 h-5" />
                    </div>
                    <div>
                      <h3 className="text-xl font-bold text-white">{rec.title}</h3>
                      <div className="flex items-center gap-3 mt-1">
                        <RiskBadge level={rec.severity} />
                        <span className="text-[10px] font-bold text-slate-500 uppercase tracking-widest">Confidence: {Math.round(rec.confidence * 100)}%</span>
                      </div>
                    </div>
                  </div>

                  <div className="p-4 rounded-lg bg-slate-950 border border-slate-800">
                    <p className="text-[10px] font-bold text-blue-500 uppercase tracking-widest mb-2 flex items-center gap-1">
                      <Info className="w-3 h-3" /> Evidence
                    </p>
                    <p className="text-sm text-slate-300 leading-relaxed">{rec.evidence}</p>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    {rec.affectedApps.map(app => (
                      <span key={app} className="px-2 py-1 rounded bg-slate-900 border border-slate-800 text-[10px] text-slate-400 font-bold">{app}</span>
                    ))}
                  </div>
                </div>

                <div className="w-full lg:w-80 space-y-4">
                  <div className="p-4 rounded-lg bg-emerald-500/5 border border-emerald-500/10">
                    <p className="text-[10px] font-bold text-emerald-500 uppercase tracking-widest mb-3">Suggested Action</p>
                    <p className="text-sm font-bold text-slate-200 mb-4">{rec.suggestedAction}</p>
                    <Button
                      type="button"
                      className="w-full bg-emerald-600 hover:bg-emerald-500 text-white"
                      onClick={() => handleStatus(rec.id, actions.primary.status)}
                    >
                      {actions.primary.label}
                    </Button>
                    <p className="mt-3 text-[10px] text-slate-500">
                      Advisory only. Uitvoering loopt via Security Reviewer, Remediation Planner of policy-gated action flows.
                    </p>
                  </div>
                  <div className="flex gap-2">
                    <Button variant="outline" size="sm" className="flex-1 bg-slate-900 border-slate-800 text-slate-400" onClick={() => handleStatus(rec.id, actions.secondary.status)}>
                      <Clock className="w-3 h-3 mr-2" /> {actions.secondary.label}
                    </Button>
                    <Button variant="outline" size="sm" className="flex-1 bg-slate-900 border-slate-800 text-slate-400" onClick={() => handleStatus(rec.id, actions.destructive.status)}>
                      <X className="w-3 h-3 mr-2" /> {actions.destructive.label}
                    </Button>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
};

export default AIRecommendations;
