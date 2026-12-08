import { useEffect, useState } from "react";
import { appopsClient } from "@/api/appopsClient";
import { AITool } from "@/types/ai";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { Shield, Lock, Info, CheckCircle2, XCircle } from "lucide-react";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { cn } from "@/lib/utils";

const AITools = () => {
  const [tools, setTools] = useState<AITool[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    appopsClient.getAITools().then(data => {
      setTools(data);
      setLoading(false);
    });
  }, []);

  const blockedTools = [
    { name: 'run_shell', reason: 'Security Policy: No direct shell access allowed.' },
    { name: 'delete_volume', reason: 'Safety Policy: Destructive actions blocked for AI.' },
    { name: 'show_secret', reason: 'Privacy Policy: Secrets are zero-knowledge.' },
  ];

  if (loading) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("ai_tools")} />
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-3 xl:flex-row xl:items-end xl:justify-between">
        <div>
          <h2 className="text-3xl font-bold tracking-tight text-white flex items-center gap-3">
            <Shield className="w-8 h-8 text-blue-500" /> AI Tools & Permissions
          </h2>
          <p className="text-slate-400 mt-1">Governancecatalogus voor read-only analyse en approval-gated voorstellen.</p>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1fr)_340px] 2xl:grid-cols-[minmax(0,1fr)_420px]">
        <div className="min-w-0 space-y-6">
          <Card className="overflow-hidden bg-slate-900/50 border-slate-800">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Governed Catalog</CardTitle></CardHeader>
            <CardContent className="max-w-full overflow-hidden p-0">
              <div className="grid gap-3 p-4 sm:hidden">
                {tools.map(tool => (
                  <div key={tool.id} className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <p className="break-words text-xs font-bold text-slate-200">{tool.name}</p>
                        <p className="mt-1 text-[10px] leading-4 text-slate-500">{tool.description}</p>
                      </div>
                      <span className={cn(
                        "shrink-0 rounded px-1.5 py-0.5 text-[9px] font-bold uppercase",
                        tool.type === 'mutate' ? "bg-amber-500/10 text-amber-500" : "bg-blue-500/10 text-blue-500"
                      )}>{tool.type}</span>
                    </div>
                    <div className="mt-3 grid grid-cols-2 gap-2 text-[10px]">
                      <div className="rounded border border-slate-800 bg-slate-900 px-2 py-1.5 text-slate-400">
                        {tool.requiresApproval ? "Approval required" : "Read-only allowed"}
                      </div>
                      <div className="rounded border border-slate-800 bg-slate-900 px-2 py-1.5 font-mono text-slate-400">
                        {tool.rateLimit}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
              <div className="hidden max-w-full overflow-x-auto sm:block">
              <table className="min-w-[760px] w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-950 border-b border-slate-800">
                    <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">Tool</th>
                    <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">Type</th>
                    <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">Governance</th>
                    <th className="px-6 py-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">Rate Limit</th>
                  </tr>
                </thead>
                <tbody>
                  {tools.map(tool => (
                    <tr key={tool.id} className="border-b border-slate-800 hover:bg-slate-900/50 transition-colors">
                      <td className="px-6 py-4">
                        <div className="flex flex-col">
                          <span className="text-xs font-bold text-slate-200">{tool.name}</span>
                          <span className="text-[10px] text-slate-500">{tool.description}</span>
                        </div>
                      </td>
                      <td className="px-6 py-4">
                        <span className={cn(
                          "px-1.5 py-0.5 rounded text-[9px] font-bold uppercase",
                          tool.type === 'mutate' ? "bg-amber-500/10 text-amber-500" : "bg-blue-500/10 text-blue-500"
                        )}>{tool.type}</span>
                      </td>
                      <td className="px-6 py-4">
                        {tool.requiresApproval ? (
                          <Lock className="w-3 h-3 text-amber-500" />
                        ) : (
                          <CheckCircle2 className="w-3 h-3 text-emerald-500" />
                        )}
                        <span className="sr-only">{tool.requiresApproval ? "Approval required" : "Read-only allowed"}</span>
                      </td>
                      <td className="px-6 py-4 text-[10px] font-mono text-slate-400">{tool.rateLimit}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              </div>
            </CardContent>
          </Card>
        </div>

        <div className="min-w-0 space-y-6">
          <Card className="bg-rose-500/5 border-rose-500/20">
            <CardHeader><CardTitle className="text-sm font-bold text-rose-500 flex items-center gap-2"><XCircle className="w-4 h-4" /> Blocked Tools</CardTitle></CardHeader>
            <CardContent className="space-y-4">
              {blockedTools.map(t => (
                <div key={t.name} className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <p className="text-xs font-bold text-slate-200 mb-1">{t.name}</p>
                  <p className="text-[10px] text-slate-500">{t.reason}</p>
                </div>
              ))}
            </CardContent>
          </Card>

          <Card className="bg-slate-900/50 border-slate-800">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Audit Requirement</CardTitle></CardHeader>
            <CardContent className="p-4 rounded-lg bg-blue-600/5 border border-blue-500/10 flex items-start gap-3">
              <Info className="w-4 h-4 text-blue-500 shrink-0" />
              <p className="text-[10px] text-slate-400 leading-relaxed">Deze pagina voert geen tools uit. Mutaties blijven voorstellen en lopen pas via expliciete policy-, approval- en auditflows.</p>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
};

export default AITools;
