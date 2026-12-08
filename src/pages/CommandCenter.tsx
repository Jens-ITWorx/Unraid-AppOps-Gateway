import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { cn } from "@/lib/utils";
import { AlertCircle, ChevronLeft, ChevronRight, History, Info, Loader2, Mic, RotateCcw, Search, Send, ShieldAlert, ShieldCheck, Zap } from "lucide-react";
import { StatusChip } from "@/components/StatusChip";
import { RiskBadge } from "@/components/RiskBadge";
import { ActionPlan, ActionRegistryDetail, ActionRegistryResponse, ActionResult, PreflightPreview } from "@/types/appops";
import { PolicyBadge, ActionPlanPreview, ActionButton } from "@/components/PolicyAction";
import { appopsClient } from "@/api/appopsClient";
import { showSuccess, showError } from "@/utils/toast";
import { LiveActivityFeed } from "@/components/LiveActivityFeed";
import { buildActionRegistryPresetView, buildActionRegistryView, getActionRegistryPresetFilters, paginateActionRegistryItems, type ActionRegistryFilters, type ActionRegistryPreset } from "@/lib/actionRegistryView";
import { buildCommandPreflightRequest } from "@/lib/commandPreflight";
import { buildCommandActionFollowup, type CommandActionFollowup } from "@/lib/commandActionFollowup";
import { buildCommandActionView } from "@/lib/commandActionView";
import { normalizeCommandCenterQuery } from "@/lib/commandCenterQuery";
import { formatOperatorError } from "@/lib/operatorError";
import { usePermission } from "@/hooks/useUserSession";

type BrowserSpeechRecognition = {
  continuous: boolean;
  interimResults: boolean;
  lang: string;
  start: () => void;
  stop: () => void;
  onresult: ((event: { results: ArrayLike<{ 0: { transcript: string }; isFinal: boolean }> }) => void) | null;
  onerror: ((event: { error: string }) => void) | null;
  onend: (() => void) | null;
};

type SpeechRecognitionConstructor = new () => BrowserSpeechRecognition;

const registryExecutionStatus = (detail: ActionRegistryDetail) => {
  if (detail.executionMode === "command_center") return "command executor";
  if (detail.executionMode === "approval_then_execute") return "approval executor";
  if (detail.executionMode === "dedicated_surface") return "dedicated surface";
  if (detail.policyDecision === "blocked") return "blocked boundary";
  return "governance only";
};

const CommandCenter = () => {
  const operatorUnlocked = usePermission("actions.execute");
  const [searchParams, setSearchParams] = useSearchParams();
  const handoffQuery = normalizeCommandCenterQuery(searchParams.get("query"));
  const [input, setInput] = useState(handoffQuery);
  const [preview, setPreview] = useState<ActionPlan | null>(null);
  const [previewPreflight, setPreviewPreflight] = useState<PreflightPreview | null>(null);
  const [isExecuting, setIsExecuting] = useState(false);
  const [isSearching, setIsSearching] = useState(false);
  const [isLoadingPreviewPreflight, setIsLoadingPreviewPreflight] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [commandFollowup, setCommandFollowup] = useState<CommandActionFollowup | null>(null);
  const [previewPreflightError, setPreviewPreflightError] = useState<string | null>(null);
  const [registry, setRegistry] = useState<ActionRegistryResponse | null>(null);
  const [registryQuery, setRegistryQuery] = useState(handoffQuery);
  const [registryCategory, setRegistryCategory] = useState("all");
  const [registryRisk, setRegistryRisk] = useState<ActionRegistryFilters["risk"]>("all");
  const [registryPolicy, setRegistryPolicy] = useState<ActionRegistryFilters["policyDecision"]>("all");
  const [registryCapability, setRegistryCapability] = useState<ActionRegistryFilters["capability"]>("all");
  const [activeRegistryPreset, setActiveRegistryPreset] = useState<ActionRegistryPreset | null>(null);
  const [registryError, setRegistryError] = useState<string | null>(null);
  const [isLoadingRegistry, setIsLoadingRegistry] = useState(true);
  const [selectedRegistryDetail, setSelectedRegistryDetail] = useState<ActionRegistryDetail | null>(null);
  const [selectedPreflight, setSelectedPreflight] = useState<PreflightPreview | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [preflightError, setPreflightError] = useState<string | null>(null);
  const [loadingDetailId, setLoadingDetailId] = useState<string | null>(null);
  const [registryPage, setRegistryPage] = useState(1);
  const [isListening, setIsListening] = useState(false);
  const [speechError, setSpeechError] = useState<string | null>(null);

  const startListening = () => {
    const speechWindow = window as typeof window & { SpeechRecognition?: SpeechRecognitionConstructor; webkitSpeechRecognition?: SpeechRecognitionConstructor };
    const Recognition = speechWindow.SpeechRecognition || speechWindow.webkitSpeechRecognition;
    if (!Recognition) {
      setSpeechError("Spraakherkenning wordt niet ondersteund door deze browser. Gebruik Chrome/Edge of voer het commando als tekst in.");
      return;
    }
    setSpeechError(null);
    const recognition = new Recognition();
    recognition.lang = "nl-BE";
    recognition.continuous = false;
    recognition.interimResults = true;
    recognition.onresult = (event) => {
      const transcript = Array.from(event.results).map(result => result[0]?.transcript || "").join(" ").trim();
      if (transcript) setInput(transcript);
    };
    recognition.onerror = (event) => {
      setSpeechError(event.error === "not-allowed" ? "Microfoontoegang is geweigerd. Sta microfoonrechten toe; op een LAN-adres kan HTTPS vereist zijn." : `Spraakherkenning mislukt: ${event.error}.`);
      setIsListening(false);
    };
    recognition.onend = () => setIsListening(false);
    try {
      recognition.start();
      setIsListening(true);
    } catch {
      setSpeechError("De microfoon kon niet worden gestart. Controleer browserrechten en HTTPS.");
    }
  };

  useEffect(() => {
    let mounted = true;

    const loadRegistry = async () => {
      setIsLoadingRegistry(true);
      setRegistryError(null);
      try {
        const response = await appopsClient.getActionRegistry();
        if (mounted) {
          setRegistry(response);
        }
      } catch (err) {
        if (mounted) {
          setRegistryError(formatOperatorError(err, "Action registry kon niet worden geladen."));
        }
      } finally {
        if (mounted) {
          setIsLoadingRegistry(false);
        }
      }
    };

    loadRegistry();
    return () => {
      mounted = false;
    };
  }, []);

  useEffect(() => {
    if (!handoffQuery) return;
    setInput(handoffQuery);
    setRegistryQuery(handoffQuery);
    setActiveRegistryPreset(null);
  }, [handoffQuery]);

  const registryView = useMemo(() => buildActionRegistryView(registry?.items || [], {
    query: registryQuery,
    category: registryCategory,
    risk: registryRisk,
    policyDecision: registryPolicy,
    capability: registryCapability,
  }), [registry, registryCapability, registryCategory, registryPolicy, registryQuery, registryRisk]);

  const filteredRegistry = registryView.items;
  const registryPagination = useMemo(
    () => paginateActionRegistryItems(filteredRegistry, registryPage),
    [filteredRegistry, registryPage],
  );

  useEffect(() => {
    setRegistryPage(1);
  }, [registryCapability, registryCategory, registryPolicy, registryQuery, registryRisk]);

  const clearRegistryFilters = () => {
    setRegistryQuery("");
    setRegistryCategory("all");
    setRegistryRisk("all");
    setRegistryPolicy("all");
    setRegistryCapability("all");
    setActiveRegistryPreset(null);
  };

  const applyRegistryPreset = (preset: ActionRegistryPreset) => {
    const presetFilters = getActionRegistryPresetFilters(preset);
    setRegistryQuery("");
    setRegistryCategory("all");
    setRegistryRisk("all");
    setRegistryPolicy(presetFilters.policyDecision || "all");
    setRegistryCapability(presetFilters.capability || "all");
    setActiveRegistryPreset(preset);
  };

  const handleSearch = async () => {
    if (!input) return;
    setIsSearching(true);
    setError(null);
    setCommandFollowup(null);
    
    try {
      const plan = await appopsClient.getActionPlan(input, 'manual');
      
      if (plan) {
        setPreview(plan);
        setPreviewPreflight(null);
        setPreviewPreflightError(null);
      } else {
        setPreview(null);
        setPreviewPreflight(null);
        setPreviewPreflightError(null);
        setError("Intent onbekend. Probeer een commando zoals 'herstart widefrog', 'check unraid', 'voeg breaking bad toe aan sonarr' of 'scan plex'.");
      }
    } catch (err) {
      setPreview(null);
      setPreviewPreflight(null);
      setPreviewPreflightError(null);
      setError(formatOperatorError(err, "Intent preview kon niet worden geladen."));
    }
    setIsSearching(false);
  };

  const handleAuditPreview = async () => {
    if (!preview) return;
    setIsLoadingPreviewPreflight(true);
    setPreviewPreflightError(null);
    try {
      const request = buildCommandPreflightRequest(preview);
      const preflight = await appopsClient.previewAction(request.action, request.target);
      setPreviewPreflight(preflight);
    } catch (err) {
      setPreviewPreflight(null);
      setPreviewPreflightError(formatOperatorError(err, "Audit preview kon niet worden geladen."));
    } finally {
      setIsLoadingPreviewPreflight(false);
    }
  };

  const handleExecute = async () => {
    if (!preview) return;
    setIsExecuting(true);
    setCommandFollowup(null);
    try {
      const result: ActionResult = await appopsClient.executeAction(preview);
      const followup = buildCommandActionFollowup(result, preview);
      const success = result.success && (result.result === 'success' || result.decision === 'allowed' || result.status === 'success');
      const needsApproval = result.decision === 'approval_required' || result.result === 'approval_required' || result.result === 'approval_requested';
      const blocked = result.decision === 'blocked' || result.result === 'blocked' || result.status === 'blocked';

      setCommandFollowup(followup);

      if (success || needsApproval) {
        showSuccess(result.message);
      } else if (blocked || result.status === 'missing_config' || result.decision === 'failed') {
        showError(result.message);
      } else {
        showError(result.message);
      }
    } catch (err) {
      const message = formatOperatorError(err, "Actie kon niet worden verwerkt.");
      setCommandFollowup({
        tone: "error",
        title: "Actie vraagt aandacht",
        message,
        links: [{ label: "Open audit", href: "/audit" }],
      });
      showError(message);
    } finally {
      setIsExecuting(false);
    }
  };

  const handleRequestApproval = async () => {
    if (!preview) return;
    setIsExecuting(true);
    setCommandFollowup(null);
    try {
      const result: ActionResult = await appopsClient.requestApproval(preview);
      setCommandFollowup(buildCommandActionFollowup(result, preview));
      if (result.success || result.result === 'approval_required' || result.decision === 'approval_required' || result.result === 'approval_requested') {
        showSuccess(result.message);
      } else {
        showError(result.message);
      }
    } catch (err) {
      const message = formatOperatorError(err, "Approval kon niet worden aangevraagd.");
      setCommandFollowup({
        tone: "error",
        title: "Approval handoff mislukt",
        message,
        links: [{ label: "Open approvals", href: "/approvals" }],
      });
      showError(message);
    } finally {
      setIsExecuting(false);
    }
  };

  const handleInspectAction = async (id: string) => {
    setLoadingDetailId(id);
    setDetailError(null);
    setPreflightError(null);
    setSelectedPreflight(null);
    try {
      const detail = await appopsClient.getActionRegistryDetail(id);
      setSelectedRegistryDetail(detail);
      try {
        const preflight = await appopsClient.previewAction(detail.id, detail.target);
        setSelectedPreflight(preflight);
      } catch (err) {
        setSelectedPreflight(null);
        setPreflightError(formatOperatorError(err, "Preflight preview kon niet worden geladen."));
      }
    } catch (err) {
      setDetailError(formatOperatorError(err, "Action detail kon niet worden geladen."));
      setSelectedRegistryDetail(null);
      setSelectedPreflight(null);
    } finally {
      setLoadingDetailId(null);
    }
  };

  return (
    <div className="w-full space-y-8">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Policy-aware execution</p>
          <h2>Command Center</h2>
          <p className="mt-1 text-sm text-slate-400">Van intent naar controleerbaar plan, policybesluit en auditspoor.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <StatusChip status={isListening ? "listening" : "ready"} />
          <Link to="/audit">
            <Button variant="outline" size="sm">
              <History className="h-4 w-4" /> Audit Log
            </Button>
          </Link>
        </div>
      </div>

      <div className="signal-rail rounded-md border border-slate-700 bg-slate-900 p-2 pl-3">
        <div className="flex min-w-0 items-center gap-1">
          <Button type="button" variant="ghost" size="icon" onClick={startListening} disabled={isListening} className={cn("shrink-0", isListening ? "text-rose-400" : "text-slate-400")} aria-label="Start spraakherkenning" title="Spreek commando in">
            {isListening ? <Loader2 className="h-5 w-5 animate-spin" /> : <Mic className="h-5 w-5" />}
          </Button>
          <Input 
            aria-label="Opdracht voor Command Center"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && operatorUnlocked && handleSearch()}
            placeholder="Bijv: herstart widefrog, check unraid..." 
            className="h-14 min-w-0 flex-1 border-none bg-transparent font-display text-lg font-medium text-white placeholder:text-slate-600 focus-visible:bg-transparent focus-visible:ring-0"
          />
          <Button onClick={handleSearch} disabled={isSearching || !operatorUnlocked} className="h-12 shrink-0 px-5" aria-label="Maak commandoplan" title={operatorUnlocked ? "Commando analyseren" : "Je account mag geen commandoplan maken."}>
            {isSearching ? <Zap className="w-5 h-5 animate-pulse" /> : <Send className="w-5 h-5" />}
            <span className="hidden sm:inline">Analyseer</span>
          </Button>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 px-2 pt-2">
          <p className="font-mono text-[9px] uppercase text-slate-500">Intent parsing · policy preview · preflight · audit</p>
          <p className="font-mono text-[9px] uppercase text-slate-600">Bron: handmatig</p>
        </div>
      </div>

      {speechError && <div className="flex items-center gap-3 rounded-md border border-amber-500/20 bg-amber-500/5 p-4 text-sm text-amber-100"><AlertCircle className="h-4 w-4 shrink-0" />{speechError}</div>}

      {handoffQuery && (
        <Card className="border-blue-500/20 bg-blue-500/5">
          <CardContent className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <p className="text-sm font-bold text-blue-100">Context uit handoff geladen</p>
              <p className="mt-1 text-xs text-blue-100/70">
                Command input en Action Registry zijn gefocust op "{handoffQuery}".
              </p>
            </div>
            <Button
              type="button"
              variant="outline"
              className="border-blue-500/30 bg-slate-950/70 text-blue-100 hover:bg-slate-900"
              onClick={() => {
                setInput("");
                setRegistryQuery("");
                setSearchParams({});
              }}
            >
              Wis context
            </Button>
          </CardContent>
        </Card>
      )}

      {error && (
        <div className="p-4 rounded-lg bg-rose-500/5 border border-rose-500/10 flex items-center gap-3 text-rose-500 animate-in fade-in slide-in-from-top-2">
          <AlertCircle className="w-5 h-5" />
          <p className="text-sm font-medium">{error}</p>
        </div>
      )}

      <div className="grid grid-cols-1 gap-8">
        {preview ? (
          (() => {
            const commandActionView = buildCommandActionView(preview);
            return (
          <Card className="overflow-hidden border-slate-700 bg-slate-900 animate-in fade-in slide-in-from-bottom-4 duration-300">
            <div className={cn(
              "h-1 w-full",
              preview.policy === 'allowed' ? "bg-emerald-500" : preview.policy === 'blocked' ? "bg-rose-500" : "bg-amber-500"
            )} />
            <CardContent className="p-8">
              <div className="mb-6 flex items-start justify-between">
                <div>
                  <p className="app-kicker mb-2 text-blue-400">Execution workbench</p>
                  <h3 className="text-lg font-bold text-white mb-1">Intent Preview</h3>
                  <p className="text-sm text-slate-500">Gedetecteerd plan op basis van je invoer</p>
                </div>
                <PolicyBadge decision={preview.policy} className="scale-110" />
              </div>

              <div className="mb-6 grid grid-cols-1 gap-5 border-y border-slate-800 py-5 md:grid-cols-3">
                <div className="space-y-1">
                  <p className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">Intent / Target</p>
                  <p className="text-lg font-bold text-slate-200">{preview.intent} <span className="text-slate-500 text-sm font-normal">on</span> {preview.target}</p>
                </div>
                <div className="space-y-1">
                  <p className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">Risk Level</p>
                  <RiskBadge level={preview.risk} />
                </div>
                <div className="space-y-1">
                  <p className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">Policy Reason</p>
                  <p className="text-xs text-slate-400 italic">{preview.reason}</p>
                </div>
              </div>

              {preview.policy !== 'blocked' && (
                <ActionPlanPreview plan={preview.plan} postChecks={preview.postChecks} />
              )}

              {preview.policy === 'blocked' && (
                <div className="p-6 rounded-lg bg-rose-500/5 border border-rose-500/10 flex items-center gap-4 text-rose-500">
                  <AlertCircle className="w-6 h-6 shrink-0" />
                  <p className="text-sm font-medium">Deze actie is geblokkeerd door de systeem-policy en kan niet worden uitgevoerd.</p>
                </div>
              )}

              <div className={cn(
                "mt-8 rounded-lg border p-4 text-sm",
                commandActionView.tone === "execute" && "border-emerald-500/20 bg-emerald-500/5 text-emerald-100",
                commandActionView.tone === "approval" && "border-amber-500/20 bg-amber-500/5 text-amber-100",
                commandActionView.tone === "blocked" && "border-rose-500/20 bg-rose-500/5 text-rose-100",
                commandActionView.tone === "critical" && "border-rose-500/30 bg-rose-500/10 text-rose-100",
              )}>
                <p className="font-bold text-slate-100">{commandActionView.title}</p>
                <p className="mt-1 text-xs opacity-80">{commandActionView.copy}</p>
              </div>

              <div className="flex flex-col gap-4 mt-4 sm:flex-row">
                <Button
                  type="button"
                  variant="outline"
                  onClick={handleAuditPreview}
                  disabled={isLoadingPreviewPreflight}
                  className="flex-1 bg-slate-900 border-slate-800 text-slate-300 hover:bg-slate-800"
                >
                  {isLoadingPreviewPreflight ? <Loader2 className="w-4 h-4 mr-2 animate-spin" /> : <History className="w-4 h-4 mr-2" />}
                  Audit Preview
                </Button>
                <ActionButton 
                  decision={preview.policy} 
                  risk={preview.risk} 
                  label={commandActionView.buttonLabel} 
                  className="flex-1"
                  onExecute={handleExecute}
                  onRequestApproval={handleRequestApproval}
                  disabled={isExecuting}
                />
              </div>

              {commandFollowup && (
                <div className={cn(
                  "mt-4 rounded-lg border p-4",
                  commandFollowup.tone === "success" && "border-emerald-500/20 bg-emerald-500/5 text-emerald-100",
                  commandFollowup.tone === "approval" && "border-amber-500/20 bg-amber-500/5 text-amber-100",
                  commandFollowup.tone === "error" && "border-rose-500/20 bg-rose-500/5 text-rose-100",
                )}>
                  <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                    <div>
                      <p className="text-sm font-bold">{commandFollowup.title}</p>
                      <p className="mt-1 text-xs opacity-80">{commandFollowup.message}</p>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {commandFollowup.links.map((link) => (
                        <Button key={`${link.label}-${link.href}`} asChild variant="outline" size="sm" className="border-current/20 bg-slate-950/70 text-[10px] font-bold uppercase hover:bg-slate-900">
                          <Link to={link.href}>{link.label}</Link>
                        </Button>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {previewPreflightError && (
                <div className="mt-4 flex items-center gap-3 rounded-lg border border-rose-500/10 bg-rose-500/5 p-4 text-sm text-rose-400">
                  <AlertCircle className="w-4 h-4" />
                  {previewPreflightError}
                </div>
              )}

              {previewPreflight && (
                <div className="mt-4 rounded-lg border border-blue-500/20 bg-blue-500/5 p-4 space-y-4">
                  <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                    <div>
                      <p className="text-[10px] uppercase tracking-wider text-blue-400 font-bold">Read-only audit preview</p>
                      <p className="text-sm text-slate-300 mt-1">{previewPreflight.auditPreview}</p>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <RiskBadge level={previewPreflight.risk} />
                      <PolicyBadge decision={previewPreflight.policyDecision} />
                      <StatusChip status={previewPreflight.rollbackAvailable ? "rollback" : "no rollback"} />
                    </div>
                  </div>
                  <div className="grid gap-4 md:grid-cols-2">
                    <div className="rounded border border-slate-800 bg-slate-950 p-3">
                      <p className="text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-2">Pre-checks</p>
                      <ul className="space-y-2">
                        {previewPreflight.preChecks.map((check) => (
                          <li key={check} className="text-xs text-slate-300">{check}</li>
                        ))}
                      </ul>
                    </div>
                    <div className="rounded border border-slate-800 bg-slate-950 p-3">
                      <p className="text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-2">Post-checks</p>
                      <ul className="space-y-2">
                        {previewPreflight.postChecks.map((check) => (
                          <li key={check} className="text-xs text-slate-300">{check}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {previewPreflight.affectedApps.map((app) => (
                      <span key={app} className="rounded border border-slate-800 px-2 py-1 text-[10px] text-slate-400">{app}</span>
                    ))}
                    {previewPreflight.dependencies.map((dependency) => (
                      <span key={dependency} className="rounded border border-slate-800 px-2 py-1 text-[10px] text-slate-500">{dependency}</span>
                    ))}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
            );
          })()
        ) : (
          <LiveActivityFeed className="h-72" />
        )}
      </div>

      <Card className="overflow-hidden border-slate-800 bg-slate-900">
        <CardContent className="p-6 space-y-6">
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
            <div>
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-blue-400" />
                <div>
                  <p className="app-kicker mb-1 text-blue-400">Safety boundaries</p>
                  <h3 className="text-lg font-bold text-white">Action Registry</h3>
                </div>
              </div>
              <p className="text-sm text-slate-500 mt-1">Read-only overzicht van bekende acties, policy preview en risico.</p>
            </div>
            <div className="relative w-full lg:w-80">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
            <Input
              aria-label="Actieregister doorzoeken"
              value={registryQuery}
              onChange={(event) => {
                setRegistryQuery(event.target.value);
                setActiveRegistryPreset(null);
              }}
                placeholder="Zoek actie, target, policy..."
                className="pl-9 bg-slate-950 border-slate-800 text-slate-200 placeholder:text-slate-600"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-5">
            <Select value={registryCategory} onValueChange={(value) => {
              setRegistryCategory(value);
              setActiveRegistryPreset(null);
            }}>
              <SelectTrigger className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectValue placeholder="Categorie" />
              </SelectTrigger>
              <SelectContent className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectItem value="all">Alle categorieen</SelectItem>
                {registryView.facets.categories.map((category) => (
                  <SelectItem key={category} value={category}>{category}</SelectItem>
                ))}
              </SelectContent>
            </Select>

            <Select value={registryRisk} onValueChange={(value) => {
              setRegistryRisk(value as ActionRegistryFilters["risk"]);
              setActiveRegistryPreset(null);
            }}>
              <SelectTrigger className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectValue placeholder="Risk" />
              </SelectTrigger>
              <SelectContent className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectItem value="all">Alle risico's</SelectItem>
                <SelectItem value="critical">Critical ({registryView.facets.risk.critical})</SelectItem>
                <SelectItem value="high">Hoog ({registryView.facets.risk.high})</SelectItem>
                <SelectItem value="medium">Medium ({registryView.facets.risk.medium})</SelectItem>
                <SelectItem value="low">Laag ({registryView.facets.risk.low})</SelectItem>
              </SelectContent>
            </Select>

            <Select value={registryPolicy} onValueChange={(value) => {
              setRegistryPolicy(value as ActionRegistryFilters["policyDecision"]);
              setActiveRegistryPreset(null);
            }}>
              <SelectTrigger className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectValue placeholder="Policy" />
              </SelectTrigger>
              <SelectContent className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectItem value="all">Alle policies</SelectItem>
                <SelectItem value="blocked">Blocked ({registryView.facets.policy.blocked})</SelectItem>
                <SelectItem value="approval_required">Approval ({registryView.facets.policy.approval_required})</SelectItem>
                <SelectItem value="allowed">Allowed ({registryView.facets.policy.allowed})</SelectItem>
              </SelectContent>
            </Select>

            <Select value={registryCapability} onValueChange={(value) => {
              setRegistryCapability(value as ActionRegistryFilters["capability"]);
              setActiveRegistryPreset(null);
            }}>
              <SelectTrigger className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectValue placeholder="Capability" />
              </SelectTrigger>
              <SelectContent className="bg-slate-950 border-slate-800 text-slate-200">
                <SelectItem value="all">Alle capabilities</SelectItem>
                <SelectItem value="destructive">Destructive ({registryView.facets.capability.destructive})</SelectItem>
                <SelectItem value="operator">Operator ({registryView.facets.capability.operator})</SelectItem>
                <SelectItem value="read_only">Read-only ({registryView.facets.capability.read_only})</SelectItem>
              </SelectContent>
            </Select>

            <Button
              type="button"
              variant="outline"
              onClick={clearRegistryFilters}
              disabled={registryView.activeFilterCount === 0}
              className="border-slate-800 bg-slate-950 text-slate-300 hover:bg-slate-800"
            >
              <RotateCcw className="w-4 h-4 mr-2" />
              Reset filters
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
            <span>{filteredRegistry.length} van {registry?.summary.total || 0} acties zichtbaar</span>
            {registryView.activeFilterCount > 0 && (
              <StatusChip status={`${registryView.activeFilterCount} filters`} />
            )}
          </div>

          <div className="grid gap-3 md:grid-cols-3">
            {(["blocked_destructive", "approval_needed", "safe_read_only"] as ActionRegistryPreset[]).map((preset) => {
              const presetView = buildActionRegistryPresetView(preset, registry?.items || []);
              const Icon = preset === "blocked_destructive" ? ShieldAlert : preset === "approval_needed" ? History : ShieldCheck;
              const tone = preset === "blocked_destructive"
                ? "border-rose-500/20 bg-rose-500/5 text-rose-100 hover:bg-rose-500/10"
                : preset === "approval_needed"
                  ? "border-amber-500/20 bg-amber-500/5 text-amber-100 hover:bg-amber-500/10"
                  : "border-emerald-500/20 bg-emerald-500/5 text-emerald-100 hover:bg-emerald-500/10";
              const iconTone = preset === "blocked_destructive" ? "text-rose-400" : preset === "approval_needed" ? "text-amber-400" : "text-emerald-400";

              return (
                <Button
                  key={preset}
                  type="button"
                  variant="outline"
                  onClick={() => applyRegistryPreset(preset)}
                  className={cn("h-auto w-full min-w-0 items-start justify-start whitespace-normal p-4 text-left", tone, activeRegistryPreset === preset && "ring-1 ring-blue-400/60")}
                >
                  <Icon className={cn("mr-3 h-4 w-4 shrink-0", iconTone)} />
                  <span className="min-w-0 flex-1">
                    <span className="block text-sm font-bold">{presetView.label}</span>
                    <span className="mt-1 block text-[11px] font-medium opacity-80">{presetView.count} acties · {presetView.description}</span>
                  </span>
                </Button>
              );
            })}
          </div>

          {activeRegistryPreset && (
            <div className="rounded-lg border border-blue-500/20 bg-blue-500/5 p-4 text-sm text-blue-100">
              {(() => {
                const presetView = buildActionRegistryPresetView(activeRegistryPreset, registry?.items || []);
                return (
                  <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                    <span><strong>{presetView.label}</strong>: {presetView.description}</span>
                    <span className="text-xs text-blue-300">{presetView.count} acties in deze preset</span>
                  </div>
                );
              })()}
            </div>
          )}

          {registry?.summary && (
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                <p className="text-[10px] uppercase tracking-wider text-slate-500 font-bold">Acties</p>
                <p className="text-2xl font-black text-white">{registry.summary.total}</p>
              </div>
              <div className="rounded-lg border border-emerald-500/10 bg-emerald-500/5 p-3">
                <p className="text-[10px] uppercase tracking-wider text-emerald-500 font-bold">Allowed</p>
                <p className="text-2xl font-black text-white">{registry.summary.allowed}</p>
              </div>
              <div className="rounded-lg border border-amber-500/10 bg-amber-500/5 p-3">
                <p className="text-[10px] uppercase tracking-wider text-amber-500 font-bold">Approval</p>
                <p className="text-2xl font-black text-white">{registry.summary.approvalRequired}</p>
              </div>
              <div className="rounded-lg border border-rose-500/10 bg-rose-500/5 p-3">
                <p className="text-[10px] uppercase tracking-wider text-rose-500 font-bold">Blocked</p>
                <p className="text-2xl font-black text-white">{registry.summary.blocked}</p>
              </div>
            </div>
          )}

          {isLoadingRegistry && (
            <div className="flex items-center gap-3 rounded-lg border border-slate-800 bg-slate-950 p-4 text-sm text-slate-400">
              <Loader2 className="w-4 h-4 animate-spin text-blue-400" />
              Registry laden...
            </div>
          )}

          {registryError && (
            <div className="flex items-center gap-3 rounded-lg border border-rose-500/10 bg-rose-500/5 p-4 text-sm text-rose-400">
              <AlertCircle className="w-4 h-4" />
              {registryError}
            </div>
          )}

          {!isLoadingRegistry && !registryError && (
            <div className="rounded-lg border border-slate-800 overflow-hidden">
              <div className="hidden md:grid grid-cols-[minmax(180px,1.5fr)_88px_96px_76px_128px_minmax(152px,1fr)_90px] gap-3 bg-slate-950 px-4 py-3 text-[10px] font-bold uppercase tracking-wider text-slate-500">
                <span>Actie</span>
                <span>Categorie</span>
                <span>Target</span>
                <span>Risk</span>
                <span>Policy</span>
                <span>Reason</span>
                <span>Inspect</span>
              </div>
              <div className="max-h-[520px] overflow-y-auto divide-y divide-slate-800">
                {registryPagination.items.map((item) => (
                  <div key={item.id} className={cn(
                    "grid gap-3 px-4 py-4 md:grid-cols-[minmax(180px,1.5fr)_88px_96px_76px_128px_minmax(152px,1fr)_90px] md:items-center hover:bg-slate-950/70",
                    selectedRegistryDetail?.id === item.id && "bg-blue-500/5"
                  )}>
                    <div className="min-w-0">
                      <p className="font-bold text-slate-100 truncate">{item.label}</p>
                      <p className="text-xs text-slate-500 truncate">{item.id}</p>
                    </div>
                    <span className="text-xs font-bold uppercase text-slate-400">{item.category}</span>
                    <span className="text-xs text-slate-400 truncate">{item.target}</span>
                    <RiskBadge level={item.risk} />
                    <div className="flex flex-wrap gap-2">
                      <PolicyBadge decision={item.policyDecision} />
                      <StatusChip status={item.capability.replace("_", " ")} />
                      <StatusChip status={(item.executionMode || "governance_only").replace(/_/g, " ")} />
                    </div>
                    <p className="text-xs text-slate-500 line-clamp-2">{item.policyReason}</p>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => handleInspectAction(item.id)}
                      disabled={loadingDetailId === item.id}
                      className="h-8 border-slate-800 bg-slate-950 text-slate-300 hover:bg-slate-800"
                    >
                      {loadingDetailId === item.id ? <Loader2 className="w-3 h-3 animate-spin" /> : <Info className="w-3 h-3" />}
                      <span className="ml-2">Details</span>
                    </Button>
                  </div>
                ))}
                {filteredRegistry.length === 0 && (
                  <div className="px-4 py-10 text-center text-sm text-slate-500">
                    Geen acties gevonden voor deze filter.
                  </div>
                )}
              </div>
              {filteredRegistry.length > 0 && (
                <div className="flex flex-col gap-3 border-t border-slate-800 bg-slate-950 px-4 py-3 text-xs text-slate-400 sm:flex-row sm:items-center sm:justify-between">
                  <span>
                    Acties {registryPagination.start}-{registryPagination.end} van {registryPagination.total}
                  </span>
                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => setRegistryPage((page) => Math.max(1, page - 1))}
                      disabled={registryPagination.page <= 1}
                      className="h-8 border-slate-800 bg-slate-950 text-slate-300 hover:bg-slate-800"
                      title="Vorige pagina"
                    >
                      <ChevronLeft className="h-4 w-4" />
                      <span className="sr-only">Vorige pagina</span>
                    </Button>
                    <span>Pagina {registryPagination.page} van {registryPagination.pageCount}</span>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => setRegistryPage((page) => Math.min(registryPagination.pageCount, page + 1))}
                      disabled={registryPagination.page >= registryPagination.pageCount}
                      className="h-8 border-slate-800 bg-slate-950 text-slate-300 hover:bg-slate-800"
                      title="Volgende pagina"
                    >
                      <ChevronRight className="h-4 w-4" />
                      <span className="sr-only">Volgende pagina</span>
                    </Button>
                  </div>
                </div>
              )}
            </div>
          )}

          {detailError && (
            <div className="flex items-center gap-3 rounded-lg border border-rose-500/10 bg-rose-500/5 p-4 text-sm text-rose-400">
              <AlertCircle className="w-4 h-4" />
              {detailError}
            </div>
          )}

          {selectedRegistryDetail && (
            <div className="rounded-lg border border-blue-500/20 bg-blue-500/5 p-5 space-y-5">
              <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                <div>
                  <p className="text-[10px] uppercase tracking-wider text-blue-400 font-bold">Registry detail</p>
                  <h4 className="text-lg font-black text-white mt-1">{selectedRegistryDetail.label}</h4>
                  <p className="text-xs text-slate-500 mt-1">{selectedRegistryDetail.id} on {selectedRegistryDetail.target}</p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <RiskBadge level={selectedRegistryDetail.risk} />
                  <PolicyBadge decision={selectedRegistryDetail.policyDecision} />
                  <StatusChip status={registryExecutionStatus(selectedRegistryDetail)} />
                </div>
              </div>

              <div className="grid gap-4 lg:grid-cols-3 2xl:grid-cols-4">
                <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                  <p className="text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-3">Blast radius</p>
                  <ul className="space-y-2">
                    {selectedRegistryDetail.blastRadius.map((item) => (
                      <li key={item} className="text-xs text-slate-300">{item}</li>
                    ))}
                  </ul>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                  <p className="text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-3">Safeguards</p>
                  <ul className="space-y-2">
                    {selectedRegistryDetail.safeguards.map((item) => (
                      <li key={item} className="text-xs text-slate-300">{item}</li>
                    ))}
                  </ul>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                  <p className="text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-3">Operator guidance</p>
                  <p className="text-xs text-slate-300">{selectedRegistryDetail.operatorGuidance}</p>
                  <p className="text-[10px] uppercase tracking-wider text-slate-600 font-bold mt-4 mb-2">Related</p>
                  <div className="flex flex-wrap gap-2">
                    {selectedRegistryDetail.relatedSurfaces.map((item) => (
                      <Button key={item} asChild variant="outline" size="sm" className="h-7 border-slate-800 bg-slate-900 px-2 text-[10px] font-bold uppercase text-blue-300 hover:bg-slate-800">
                        <Link to={item}>{item}</Link>
                      </Button>
                    ))}
                  </div>
                </div>
              </div>

              {preflightError && (
                <div className="flex items-center gap-3 rounded-lg border border-amber-500/10 bg-amber-500/5 p-4 text-sm text-amber-400">
                  <AlertCircle className="w-4 h-4" />
                  {preflightError}
                </div>
              )}

              {selectedPreflight && (
                <div className="rounded-lg border border-slate-800 bg-slate-950 p-4 space-y-4">
                  <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between">
                    <div>
                      <p className="text-[10px] uppercase tracking-wider text-slate-500 font-bold">Preflight preview</p>
                      <p className="text-sm text-slate-300 mt-1">{selectedPreflight.auditPreview}</p>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <RiskBadge level={selectedPreflight.risk} />
                      <PolicyBadge decision={selectedPreflight.policyDecision} />
                      <StatusChip status={selectedPreflight.rollbackAvailable ? "rollback" : "no rollback"} />
                    </div>
                  </div>

                  <div className="grid gap-4 md:grid-cols-2">
                    <div>
                      <p className="text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-2">Pre-checks</p>
                      <ul className="space-y-2">
                        {selectedPreflight.preChecks.map((check) => (
                          <li key={check} className="text-xs text-slate-300">{check}</li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <p className="text-[10px] uppercase tracking-wider text-slate-500 font-bold mb-2">Post-checks</p>
                      <ul className="space-y-2">
                        {selectedPreflight.postChecks.map((check) => (
                          <li key={check} className="text-xs text-slate-300">{check}</li>
                        ))}
                      </ul>
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-2 pt-2 border-t border-slate-800">
                    {selectedPreflight.affectedApps.map((app) => (
                      <span key={app} className="rounded border border-slate-800 px-2 py-1 text-[10px] text-slate-400">{app}</span>
                    ))}
                    {selectedPreflight.dependencies.map((dependency) => (
                      <span key={dependency} className="rounded border border-slate-800 px-2 py-1 text-[10px] text-slate-500">{dependency}</span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
};

export default CommandCenter;
