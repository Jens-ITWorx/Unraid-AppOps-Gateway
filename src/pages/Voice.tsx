import { useEffect, useMemo, useState } from "react";
import { appopsClient } from "@/api/appopsClient";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { AlertCircle, CheckCircle2, Copy, ExternalLink, History, KeyRound, Mic, Play, RefreshCw, Shield, Smartphone, Terminal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { RouteLoadingCard } from "@/components/RouteLoadingCard";
import { showSuccess } from "@/utils/toast";
import { AuditEvent, HomeAssistantExport, HomeAssistantVoiceReadiness, SetupStatus, VoiceCommand, VoiceIntentTestResult } from "@/types/appops";
import { StatusChip } from "@/components/StatusChip";
import { buildRouteLoadingState } from "@/lib/routeLoadingView";
import { cn } from "@/lib/utils";
import { formatOperatorError } from "@/lib/operatorError";

const yamlTabs = [
  { id: "all", label: "Alles" },
  { id: "rest", label: "rest_command" },
  { id: "scripts", label: "scripts" },
  { id: "dashboard", label: "dashboard" },
  { id: "secrets", label: "secrets" },
];

const Voice = () => {
  const [commands, setCommands] = useState<VoiceCommand[]>([]);
  const [haExport, setHaExport] = useState<HomeAssistantExport | null>(null);
  const [haReadiness, setHaReadiness] = useState<HomeAssistantVoiceReadiness | null>(null);
  const [voiceError, setVoiceError] = useState("");
  const [isLoadingVoice, setIsLoadingVoice] = useState(true);
  const [testInput, setTestInput] = useState("");
  const [isTesting, setIsTesting] = useState(false);
  const [testResult, setTestResult] = useState<VoiceIntentTestResult | null>(null);
  const [dryRunResult, setDryRunResult] = useState<VoiceIntentTestResult | null>(null);
  const [voiceHistory, setVoiceHistory] = useState<AuditEvent[]>([]);
  const [setupStatus, setSetupStatus] = useState<SetupStatus | null>(null);
  const [yamlView, setYamlView] = useState("all");
  const [activeTab, setActiveTab] = useState("gemini");

  const loadVoiceBridge = async () => {
    setIsLoadingVoice(true);
    setVoiceError("");
    void appopsClient.getAuditLogs(100).then(logs => {
      setVoiceHistory(logs.filter(log => log.source === "voice"));
    }).catch(() => undefined);

    try {
      const currentSetupStatus = await appopsClient.getSetupStatus().catch(() => null);
      if (currentSetupStatus) {
        setSetupStatus(currentSetupStatus);
      }

      const [commandsResult, exportResult, readinessResult] = await Promise.allSettled([
        appopsClient.getVoiceCommands(),
        appopsClient.getHomeAssistantExport(),
        appopsClient.getHomeAssistantVoiceReadiness(),
      ]);

      if (commandsResult.status === "fulfilled") {
        setCommands(commandsResult.value);
      } else {
        setCommands([]);
      }

      if (exportResult.status === "fulfilled") {
        setHaExport(exportResult.value);
      } else {
        setHaExport(null);
      }

      if (readinessResult.status === "fulfilled") {
        setHaReadiness(readinessResult.value);
      } else {
        setHaReadiness(null);
      }

      const firstVoiceFailure = [commandsResult, exportResult, readinessResult].find(result => result.status === "rejected");
      if (firstVoiceFailure?.status === "rejected") {
        setVoiceError(formatVoiceError(firstVoiceFailure.reason));
      }
    } finally {
      setIsLoadingVoice(false);
    }
  };

  useEffect(() => {
    loadVoiceBridge();
  }, []);

  const selectedYaml = useMemo(() => {
    if (!haExport) return "";
    if (yamlView === "rest") return haExport.restCommandsYaml || "";
    if (yamlView === "scripts") return haExport.scriptsYaml || "";
    if (yamlView === "dashboard") return haExport.dashboardYaml || "";
    if (yamlView === "secrets") return haExport.secretsYaml || "";
    return haExport.yaml;
  }, [haExport, yamlView]);

  const copyText = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    showSuccess(`${label} gekopieerd.`);
  };

  const handleTestIntent = async () => {
    if (!testInput.trim()) return;
    setIsTesting(true);
    setVoiceError("");
    try {
      setTestResult(await appopsClient.testVoiceIntent(testInput));
    } catch (error) {
      setTestResult(null);
      setVoiceError(formatVoiceError(error));
    } finally {
      setIsTesting(false);
    }
  };

  const handleDryRun = async (command: VoiceCommand) => {
    setVoiceError("");
    try {
      setDryRunResult(await appopsClient.dryRunVoiceCommand(command.id));
      showSuccess("Dry-run uitgevoerd zonder actie.");
    } catch (error) {
      setDryRunResult(null);
      setVoiceError(formatVoiceError(error));
    }
  };

  const voiceStep = setupStatus?.steps.find(step => step.id === "voice");
  const homeAssistantMissing = Boolean(setupStatus?.missingOptionalSources.includes("home_assistant"));
  const voiceReadinessLabel = haReadiness?.operational
    ? "Gemini Assist operationeel"
    : haReadiness?.apiReachable
      ? `Home Assistant live - ${haReadiness.detectedScriptCount}/${haReadiness.expectedScriptCount} scripts`
      : voiceStep?.status === "complete"
        ? "Bridgeconfig opgeslagen"
    : homeAssistantMissing
      ? "Home Assistant ontbreekt"
      : "Setup vereist";
  const voiceWarningText = homeAssistantMissing
    ? "Home Assistant connector mist HOME_ASSISTANT_URL en HOME_ASSISTANT_TOKEN. Voice export blijft safe, maar Home Assistant delivery/readiness is nog niet compleet."
    : "APP_OPS_VOICE_TOKEN ontbreekt of is nog niet bevestigd. Exports tonen alleen secret placeholders.";

  if (isLoadingVoice && !setupStatus) {
    return (
      <div className="space-y-8">
        <RouteLoadingCard state={buildRouteLoadingState("voice")} />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="app-page-header">
        <div>
          <p className="app-kicker mb-2 text-blue-400">Governed voice ingress</p>
          <h2>Voice Bridge</h2>
          <p className="mt-1 text-sm text-slate-400">Home Assistant export, Gemini handoff, allowlist en policy dry-runs.</p>
        </div>
        <div className="flex items-center gap-3 rounded-md border border-slate-800 bg-slate-900 px-4 py-3">
          <Shield className="h-4 w-4 text-emerald-400" />
          <div>
            <p className="text-xs font-bold uppercase text-slate-500">Voice readiness</p>
            <p className="text-sm text-slate-200">{voiceReadinessLabel}</p>
          </div>
        </div>
      </div>

      {voiceStep?.status === "warning" && (
        <Card className="border-amber-500/20 bg-amber-500/5">
          <CardContent className="flex items-center gap-3 p-4 text-sm text-amber-300">
            <AlertCircle className="h-4 w-4" />
            {voiceWarningText}
          </CardContent>
        </Card>
      )}

      {voiceError && (
        <Card className="border-amber-500/20 bg-amber-500/5">
          <CardContent className="flex flex-col gap-3 p-4 text-sm text-amber-200 md:flex-row md:items-center md:justify-between">
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                <p className="font-bold text-amber-100">Voice Bridge live-auth vereist</p>
                <p className="mt-1 text-amber-100/80">{voiceError}</p>
              </div>
            </div>
            <Button onClick={loadVoiceBridge} variant="outline" className="border-amber-500/30 bg-slate-950 text-amber-100">
              <RefreshCw className="mr-2 h-4 w-4" /> Opnieuw proberen
            </Button>
          </CardContent>
        </Card>
      )}

      <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
        <TabsList className="flex h-auto flex-wrap justify-start border border-slate-800 bg-slate-900">
          <TabsTrigger value="gemini">Gemini Setup</TabsTrigger>
          <TabsTrigger value="commands">Commands</TabsTrigger>
          <TabsTrigger value="ha">Home Assistant Export</TabsTrigger>
          <TabsTrigger value="tokens">Voice Tokens</TabsTrigger>
          <TabsTrigger value="test">Test Intent</TabsTrigger>
          <TabsTrigger value="history">History</TabsTrigger>
          <TabsTrigger value="safety">Safety</TabsTrigger>
        </TabsList>

        <TabsContent value="gemini" className="space-y-4">
          {haReadiness ? (
            <Card className={haReadiness.operational ? "border-emerald-500/20 bg-emerald-500/5" : "border-amber-500/20 bg-amber-500/5"}>
              <CardHeader className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                <div>
                  <CardTitle className="flex items-center gap-2 text-base text-slate-100">
                    {haReadiness.operational ? <CheckCircle2 className="h-5 w-5 text-emerald-400" /> : <AlertCircle className="h-5 w-5 text-amber-400" />}
                    Live Gemini/Assist readiness
                  </CardTitle>
                  <p className="mt-2 text-xs text-slate-400">Gecontroleerd via de Home Assistant API op {new Date(haReadiness.lastCheckedAt).toLocaleString()}.</p>
                </div>
                <Button type="button" size="sm" variant="outline" onClick={loadVoiceBridge} disabled={isLoadingVoice} className="border-slate-700 bg-slate-950">
                  <RefreshCw className={cn("mr-2 h-4 w-4", isLoadingVoice && "animate-spin")} />
                  Opnieuw controleren
                </Button>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                  <div className="rounded-md border border-slate-800 bg-slate-950 p-3">
                    <p className="text-[10px] font-bold uppercase text-slate-500">API</p>
                    <p className={cn("mt-2 text-sm font-bold", haReadiness.apiReachable ? "text-emerald-300" : "text-amber-300")}>{haReadiness.apiReachable ? "Bereikbaar" : haReadiness.status}</p>
                  </div>
                  <div className="rounded-md border border-slate-800 bg-slate-950 p-3">
                    <p className="text-[10px] font-bold uppercase text-slate-500">AppOps scripts</p>
                    <p className="mt-2 text-sm font-bold text-slate-100">{haReadiness.detectedScriptCount}/{haReadiness.expectedScriptCount}</p>
                  </div>
                  <div className="rounded-md border border-slate-800 bg-slate-950 p-3">
                    <p className="text-[10px] font-bold uppercase text-slate-500">Conversation</p>
                    <p className={cn("mt-2 text-sm font-bold", haReadiness.conversationAvailable ? "text-emerald-300" : "text-amber-300")}>{haReadiness.conversationAvailable ? "Geladen" : "Ontbreekt"}</p>
                  </div>
                  <div className="rounded-md border border-slate-800 bg-slate-950 p-3">
                    <p className="text-[10px] font-bold uppercase text-slate-500">Gemini Conversation</p>
                    <p className={cn("mt-2 text-sm font-bold", haReadiness.geminiConversationAvailable ? "text-emerald-300" : "text-amber-300")}>{haReadiness.geminiConversationAvailable ? "Geladen" : "Ontbreekt"}</p>
                  </div>
                </div>
                <div className="grid gap-2 lg:grid-cols-2">
                  {haReadiness.steps.map(step => (
                    <div key={step.id} className="flex items-start gap-3 rounded-md border border-slate-800 bg-slate-950 p-3">
                      {step.status === "complete" ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" /> : <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />}
                      <div>
                        <p className="text-sm font-bold text-slate-200">{step.label}</p>
                        <p className="mt-1 text-xs leading-5 text-slate-500">{step.detail}</p>
                      </div>
                    </div>
                  ))}
                </div>
                {haReadiness.nextActions.length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {haReadiness.nextActions.map(action => action.id === "install_scripts" ? (
                      <Button key={action.id} type="button" size="sm" onClick={() => setActiveTab("ha")} className="bg-blue-600 text-white hover:bg-blue-500">
                        {action.label}
                      </Button>
                    ) : (
                      <Button key={action.id} asChild size="sm" variant="outline" className="border-slate-700 bg-slate-950">
                        <a href={action.href} target={action.href.startsWith("http") ? "_blank" : undefined} rel={action.href.startsWith("http") ? "noreferrer" : undefined}>
                          {action.label}
                          <ExternalLink className="ml-2 h-3.5 w-3.5" />
                        </a>
                      </Button>
                    ))}
                  </div>
                ) : null}
              </CardContent>
            </Card>
          ) : null}

          <Card className="border-blue-500/20 bg-blue-500/5">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base text-blue-100"><Smartphone className="h-5 w-5 text-blue-400" />Gemini op je smartphone</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              <p className="text-sm leading-6 text-blue-100/75">Gebruik Gemini als conversation agent binnen een Home Assistant Assist-pipeline. De gewone Gemini-app kan AppOps niet rechtstreeks aanroepen; Home Assistant stelt de geselecteerde AppOps-scripts als beveiligde tools beschikbaar.</p>
              <div className="grid gap-3 md:grid-cols-2">
                <div className="rounded-md border border-emerald-500/20 bg-emerald-500/5 p-4"><p className="text-xs font-bold uppercase text-emerald-300">Aanbevolen: volledig</p><p className="mt-2 text-sm font-bold text-slate-100">Home Assistant Companion Assist</p><p className="mt-1 text-xs leading-5 text-slate-400">Selecteer de Google Gemini Conversation-agent in de Assist-pipeline. Hiermee krijgt Gemini de scripts als tools en kan het de AppOps-respons teruggeven.</p></div>
                <div className="rounded-md border border-amber-500/20 bg-amber-500/5 p-4"><p className="text-xs font-bold uppercase text-amber-300">Beperkt</p><p className="mt-2 text-sm font-bold text-slate-100">Standaard Gemini-app + Google Home</p><p className="mt-1 text-xs leading-5 text-slate-400">De Google Home-extensie kan alleen aan Google Home blootgestelde Home Assistant-entiteiten bedienen. Dit pad biedt niet dezelfde betrouwbare script-tools en rijke AppOps-antwoorden.</p></div>
              </div>
              <div className="grid gap-3 lg:grid-cols-2">
                {(haExport?.setupGuide || []).map((step, index) => (
                  <div key={step.id} className="flex gap-3 rounded-md border border-slate-800 bg-slate-950 p-4">
                    <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded bg-blue-600 text-xs font-bold text-white">{index + 1}</div>
                    <div><p className="text-sm font-bold text-slate-100">{step.title}</p><p className="mt-1 text-xs leading-5 text-slate-400">{step.detail}</p></div>
                  </div>
                ))}
              </div>
              <div className="flex flex-wrap gap-2">
                <Button type="button" onClick={() => setActiveTab("ha")} className="bg-blue-600 text-white"><Copy className="mr-2 h-4 w-4" />Open installatie-YAML</Button>
                <Button asChild variant="outline" className="border-slate-700 bg-slate-950"><a href={haExport?.homeAssistantUrl ? `${haExport.homeAssistantUrl}/config/integrations` : "/setup?step=connectors&connector=home_assistant"} target={haExport?.homeAssistantUrl ? "_blank" : undefined} rel={haExport?.homeAssistantUrl ? "noreferrer" : undefined}>Home Assistant integraties<ExternalLink className="ml-2 h-4 w-4" /></a></Button>
                <Button asChild variant="outline" className="border-slate-700 bg-slate-950"><a href="https://www.home-assistant.io/voice_control/exposing_scripts_to_llms/" target="_blank" rel="noreferrer">Scripts aan Gemini exposen<ExternalLink className="ml-2 h-4 w-4" /></a></Button>
                <Button asChild variant="outline" className="border-slate-700 bg-slate-950"><a href="https://www.home-assistant.io/integrations/google_generative_ai_conversation/" target="_blank" rel="noreferrer">Gemini Conversation instellen<ExternalLink className="ml-2 h-4 w-4" /></a></Button>
              </div>
              {haExport?.publicBaseUrl && <p className="text-xs text-slate-500">AppOps endpoint in deze export: <span className="font-mono text-slate-300">{haExport.publicBaseUrl}</span></p>}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="commands" className="space-y-4">
          {isLoadingVoice && (
            <Card className="border-slate-800 bg-slate-900/50">
              <CardContent className="flex items-center gap-3 p-6 text-sm text-slate-400">
                <RefreshCw className="h-4 w-4 animate-spin" /> Voice commands laden...
              </CardContent>
            </Card>
          )}
          {!isLoadingVoice && commands.length === 0 && (
            <Card className="border-slate-800 bg-slate-900/50">
              <CardContent className="p-8 text-center text-slate-500">
                <Mic className="mx-auto mb-4 h-12 w-12 opacity-20" />
                <p>Geen commands beschikbaar binnen de huidige voice-policies.</p>
              </CardContent>
            </Card>
          )}
          {commands.map(command => (
            <Card key={command.id} className="border-slate-800 bg-slate-900/50">
              <CardContent className="flex flex-col gap-4 p-4 lg:flex-row lg:items-center lg:justify-between">
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-base font-bold text-slate-100">{command.label}</h3>
                    <StatusChip status={command.risk} className="scale-90" />
                    <span className={cn("rounded border px-2 py-0.5 text-[10px] font-bold uppercase", command.requiresApproval ? "border-amber-500/30 text-amber-300" : "border-emerald-500/30 text-emerald-300")}>
                      {command.policyDecision}
                    </span>
                  </div>
                  <p className="text-sm text-slate-400">{command.description}</p>
                  <div className="flex flex-wrap gap-2 text-[11px] text-slate-500">
                    <span className="font-mono">{command.method} {command.endpoint}</span>
                    <span>{command.spokenPhraseNl}</span>
                    {command.spokenPhraseEn && <span>{command.spokenPhraseEn}</span>}
                  </div>
                </div>
                <Button variant="outline" className="border-slate-700 bg-slate-950" onClick={() => handleDryRun(command)}>
                  <Play className="mr-2 h-4 w-4" /> Dry-run
                </Button>
              </CardContent>
            </Card>
          ))}
        </TabsContent>

        <TabsContent value="ha" className="space-y-4">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
              <CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Home Assistant YAML</CardTitle>
              <div className="flex flex-wrap gap-2">
                {yamlTabs.map(tab => (
                  <Button key={tab.id} size="sm" variant={yamlView === tab.id ? "default" : "outline"} onClick={() => setYamlView(tab.id)} className={yamlView === tab.id ? "bg-blue-600 text-white" : "border-slate-700 bg-slate-950"}>
                    {tab.label}
                  </Button>
                ))}
                <Button size="sm" variant="ghost" onClick={() => copyText(selectedYaml, "YAML")} disabled={!selectedYaml} className="text-blue-400">
                  <Copy className="mr-2 h-4 w-4" /> Copy
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <pre className="max-h-[560px] overflow-auto rounded-md border border-slate-800 bg-slate-950 p-4 text-xs text-slate-300">{selectedYaml || "Geen live Home Assistant export beschikbaar."}</pre>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="tokens" className="grid gap-4 lg:grid-cols-2">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader><CardTitle className="flex items-center gap-2 text-sm text-slate-200"><KeyRound className="h-4 w-4 text-blue-400" /> APP_OPS_VOICE_TOKEN</CardTitle></CardHeader>
            <CardContent className="space-y-3 text-sm text-slate-400">
              <p>Home Assistant gebruikt dit token voor AppOps voice/rest_command endpoints.</p>
              <p className="font-mono text-slate-300">Authorization: !secret appops_voice_authorization</p>
              <p className="text-xs text-slate-500">Raw token wordt niet teruggestuurd in de export of UI.</p>
            </CardContent>
          </Card>
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader><CardTitle className="flex items-center gap-2 text-sm text-slate-200"><KeyRound className="h-4 w-4 text-emerald-400" /> HOME_ASSISTANT_TOKEN</CardTitle></CardHeader>
            <CardContent className="space-y-3 text-sm text-slate-400">
              <p>AppOps gebruikt dit token alleen om Home Assistant notify-services aan te roepen.</p>
              <p className="font-mono text-slate-300">Niet gebruikt in voice export.</p>
              <p className="text-xs text-slate-500">Beheer dit via Notifications, niet via Voice Bridge.</p>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="test">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Test Intent</CardTitle></CardHeader>
            <CardContent className="space-y-5">
              <div className="flex gap-3">
                <Input value={testInput} onChange={event => setTestInput(event.target.value)} placeholder="controleer unraid" className="border-slate-800 bg-slate-950" />
                <Button onClick={handleTestIntent} disabled={isTesting} className="bg-blue-600 text-white">
                  {isTesting ? <RefreshCw className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                </Button>
              </div>
              <ResultPanel result={testResult} />
              <ResultPanel result={dryRunResult} title="Laatste command dry-run" />
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="history">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardContent className="p-0">
              {voiceHistory.length === 0 ? (
                <div className="p-8 text-center text-slate-500">
                  <History className="mx-auto mb-4 h-12 w-12 opacity-20" />
                  <p>Geen recente voice commando's gevonden.</p>
                </div>
              ) : (
                <div className="divide-y divide-slate-800">
                  {voiceHistory.map(event => (
                    <div key={event.id} className="flex items-center justify-between px-6 py-4">
                      <div className="flex items-center gap-4">
                        <div className="flex h-8 w-8 items-center justify-center rounded-full bg-blue-500/10 text-blue-500">
                          <Mic className="h-4 w-4" />
                        </div>
                        <div>
                          <p className="text-sm font-bold text-slate-200">{event.action}</p>
                          <p className="text-[10px] uppercase text-slate-500">{new Date(event.time).toLocaleString()}</p>
                        </div>
                      </div>
                      <StatusChip status={event.result} className="scale-90" />
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="safety" className="grid gap-4 lg:grid-cols-2">
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Niet geexporteerd</CardTitle></CardHeader>
            <CardContent className="space-y-3">
              {(haExport?.blocked || []).map(item => (
                <div key={item.id} className="rounded-md border border-rose-500/20 bg-rose-500/5 p-3">
                  <p className="text-sm font-bold text-rose-200">{item.label}</p>
                  <p className="mt-1 text-xs text-rose-100/70">{item.reason}</p>
                </div>
              ))}
            </CardContent>
          </Card>
          <Card className="border-slate-800 bg-slate-900/50">
            <CardHeader><CardTitle className="text-sm font-bold uppercase tracking-wider text-slate-400">Export checks</CardTitle></CardHeader>
            <CardContent className="space-y-3 text-sm text-slate-300">
              <div className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-400" /> YAML gebruikt alleen !secret appops_voice_authorization.</div>
              <div className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-400" /> HOME_ASSISTANT_TOKEN blijft buiten Voice Bridge.</div>
              <div className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-400" /> Test Intent en Dry-run voeren niets uit.</div>
              <div className="flex items-center gap-2"><Terminal className="h-4 w-4 text-blue-400" /> {commands.length} allowlisted command(s).</div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
};

const formatVoiceError = (error: unknown) => {
  const message = formatOperatorError(error, "Voice Bridge kon de live bron niet bereiken.");
  if (message.includes("401") || message.includes("403")) {
    return "De beveiligde uitvoerroute weigert deze aanvraag. Controleer APP_OPS_VOICE_TOKEN aan de Home Assistant-kant; het token hoort nooit in de browserbuild.";
  }
  return message;
};

const ResultPanel = ({ result, title = "Resultaat" }: { result: VoiceIntentTestResult | null; title?: string }) => {
  if (!result) return null;
  return (
    <div className="rounded-md border border-slate-800 bg-slate-950 p-4">
      <div className="mb-3 flex items-center justify-between">
        <p className="text-xs font-bold uppercase text-slate-500">{title}</p>
        <span className={cn("rounded border px-2 py-0.5 text-[10px] font-bold uppercase", result.status === "matched" ? "border-emerald-500/30 text-emerald-300" : "border-amber-500/30 text-amber-300")}>{result.status}</span>
      </div>
      {result.command ? (
        <div className="space-y-2 text-sm text-slate-300">
          <p><span className="text-slate-500">Command:</span> {result.command.label}</p>
          <p><span className="text-slate-500">Endpoint:</span> <span className="font-mono">{result.command.method} {result.command.endpoint}</span></p>
          <p><span className="text-slate-500">Policy:</span> {result.policyPreview?.decision} - {result.policyPreview?.reason}</p>
          <p><span className="text-slate-500">Executed:</span> {String(result.executed)}</p>
        </div>
      ) : (
        <p className="text-sm text-slate-400">{result.message}</p>
      )}
    </div>
  );
};

export default Voice;
